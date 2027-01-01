//! SSH client authentication policy, username validation, zeroized ephemeral token custody, and
//! unconditional refusal of password, keyboard-interactive, and `none` authentication.

use std::fmt;

use munio_contracts::digest::Sha512Digest;
use munio_crypto::digest::try_sha512;
use munio_custody::secret::SecretVec;
use munio_execution::BoundCredential;

use crate::error::SshError;
use crate::host_identity::{
    OPENSSH_CERT_TYPE_USER, OpenSshCertificate, check_cert_validity_window,
    validate_plain_public_key_blob,
};
use crate::transport::SshSessionId;
use crate::wire::{SSH_HOST_KEY_BINDINGS, SshHostKeyBinding, SshWireWriter};

/// RFC 4252 §5 `SSH_MSG_USERAUTH_REQUEST` message number (`50`).
pub const SSH_MSG_USERAUTH_REQUEST: u8 = 50;

/// Explicit namespace prefix isolating legacy SSH client-authentication exceptions inside
/// [`munio_execution::VerifiedTransportAppraisal::legacy_algorithm_allowlist`] from server
/// host-key, cipher, and MAC negotiation allowlist entries.
///
/// For example, authorizing legacy RSA SHA-2 client public-key authentication uses
/// `"client-auth:rsa-sha2-512"` so that server host-key KEXINIT negotiation is never widened to
/// accept `"rsa-sha2-512"` host keys.
pub const SSH_LEGACY_CLIENT_AUTH_PREFIX: &str = "client-auth:";

/// Maximum byte length of a validated SSH login username (`64` ASCII bytes).
pub const MAX_SSH_USERNAME_LEN: usize = 64;

/// Maximum byte length of an ephemeral session-bound SSH authentication token/signature payload
/// (`16 KiB`).
pub const MAX_SSH_AUTH_TOKEN_BYTES: usize = 16 * 1024;

/// Maximum permitted validity duration for a short-lived OpenSSH user certificate (`1` hour).
pub const MAX_USER_CERT_LIFETIME_SECS: u64 = 3_600;

/// Validate an SSH login username against strict POSIX/Windows safe identifier rules.
///
/// Rejects empty or oversized usernames, leading hyphens or dots, path separators, `@`,
/// whitespace, control bytes, and shell metacharacters.
///
/// # Errors
///
/// Returns [`SshError::Validation`] if `username` violates length or character rules.
pub fn validate_username(username: &str) -> Result<(), SshError> {
    if username.is_empty() || username.len() > MAX_SSH_USERNAME_LEN {
        return Err(SshError::Validation(
            "ssh username must be 1..=64 ASCII bytes",
        ));
    }
    let bytes = username.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return Err(SshError::Validation(
            "ssh username must begin with an ASCII letter or underscore",
        ));
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(SshError::Validation(
            "ssh username contains disallowed characters",
        ));
    }
    if username.contains("..") {
        return Err(SshError::Validation(
            "ssh username must not contain consecutive dots",
        ));
    }
    Ok(())
}

/// Validated SSH public-key client authentication configuration.
///
/// Admission is governed by [`SSH_HOST_KEY_BINDINGS`]: default-admitted modern algorithms are
/// accepted without exception, while non-default legacy algorithms (such as `rsa-sha2-512`,
/// `rsa-sha2-256`, or `ecdsa-sha2-nistp256`) require an explicit verified legacy allowlist entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshPublicKeyAuth {
    /// Target login username.
    pub username: String,
    /// Negotiated SSH public-key algorithm (governed by [`SSH_HOST_KEY_BINDINGS`]).
    pub key_algorithm: String,
    /// Raw SSH public-key wire blob whose leading key type must match [`SSH_HOST_KEY_BINDINGS`]
    /// and whose SHA-512 digest must equal `public_key_sha512`.
    pub public_key_blob: Vec<u8>,
    /// SHA-512 digest of `public_key_blob` (must equal `BoundCredential::material_digest()`).
    pub public_key_sha512: Sha512Digest,
}

/// Validated short-lived OpenSSH user-certificate client authentication configuration.
///
/// Carries the actual OpenSSH certificate v01 (`SSH_CERT_TYPE_USER`) wire blob rather than
/// caller-asserted metadata so principal authorization, issuing CA digest, critical options, and
/// validity lifetime are derived directly from the parsed certificate bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshUserCertificateAuth {
    /// Target login username (must be authorized as a principal in the parsed user certificate).
    pub username: String,
    /// Negotiated OpenSSH user certificate algorithm (governed by [`SSH_HOST_KEY_BINDINGS`]).
    pub cert_algorithm: String,
    /// Raw OpenSSH certificate v01 (`SSH_CERT_TYPE_USER`) wire blob whose SHA-512 digest must
    /// equal `BoundCredential::material_digest()`.
    pub cert_blob: Vec<u8>,
    /// SHA-512 digest of the pinned issuing User CA public key.
    pub ca_public_key_sha512: Sha512Digest,
}

/// Configured SSH client authentication mechanism.
///
/// Prohibited mechanisms (`Password`, `KeyboardInteractive`, `None`) are modeled explicitly so
/// any attempt to configure or use them fails closed with [`SshError::LegacyMechanismRefused`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshAuthMechanism {
    /// Public-key authentication bound to a step-scoped [`BoundCredential`].
    PublicKey(SshPublicKeyAuth),
    /// Short-lived OpenSSH user-certificate authentication bound to a step-scoped
    /// [`BoundCredential`].
    UserCertificate(SshUserCertificateAuth),
    /// Prohibited password authentication (always refused).
    Password,
    /// Prohibited keyboard-interactive authentication (always refused).
    KeyboardInteractive,
    /// Prohibited unauthenticated `none` method (always refused).
    None,
}

impl SshAuthMechanism {
    /// Expected `BoundCredential::material_digest()` for admitted authentication mechanisms, or
    /// `None` for prohibited mechanisms (or empty user-certificate blobs).
    #[must_use]
    pub fn expected_material_digest(&self) -> Option<Sha512Digest> {
        match self {
            Self::PublicKey(pk) => Some(pk.public_key_sha512),
            Self::UserCertificate(uc) => {
                if uc.cert_blob.is_empty() {
                    None
                } else {
                    try_sha512(&uc.cert_blob).ok()
                }
            }
            Self::Password | Self::KeyboardInteractive | Self::None => None,
        }
    }

    /// Configured target username for admitted authentication mechanisms, or `None` for prohibited
    /// mechanisms.
    #[must_use]
    pub fn username(&self) -> Option<&str> {
        match self {
            Self::PublicKey(pk) => Some(&pk.username),
            Self::UserCertificate(uc) => Some(&uc.username),
            Self::Password | Self::KeyboardInteractive | Self::None => None,
        }
    }

    /// Returns the prefixed legacy client-authentication allowlist token
    /// (`"client-auth:<algorithm>"`) when this mechanism uses a non-default legacy algorithm from
    /// [`SSH_HOST_KEY_BINDINGS`], or `None` for default-admitted or prohibited mechanisms.
    pub(crate) fn legacy_client_auth_token(&self) -> Option<String> {
        let binding = match self {
            Self::PublicKey(pk) => find_client_auth_binding(false, &pk.key_algorithm)?,
            Self::UserCertificate(uc) => find_client_auth_binding(true, &uc.cert_algorithm)?,
            Self::Password | Self::KeyboardInteractive | Self::None => return None,
        };
        if binding.admitted_by_default {
            None
        } else {
            Some(format!(
                "{SSH_LEGACY_CLIENT_AUTH_PREFIX}{}",
                binding.negotiated_algorithm
            ))
        }
    }
}

fn find_client_auth_binding(
    is_certificate: bool,
    negotiated_algorithm: &str,
) -> Option<&'static SshHostKeyBinding> {
    SSH_HOST_KEY_BINDINGS.iter().find(|b| {
        b.is_certificate == is_certificate && b.negotiated_algorithm == negotiated_algorithm
    })
}

fn check_client_binding_admitted(
    binding: &SshHostKeyBinding,
    legacy_allowlist: &[String],
) -> Result<(), SshError> {
    if binding.admitted_by_default
        || legacy_allowlist.iter().any(|entry| {
            entry.strip_prefix(SSH_LEGACY_CLIENT_AUTH_PREFIX) == Some(binding.negotiated_algorithm)
        })
    {
        return Ok(());
    }
    Err(SshError::LegacyMechanismRefused(
        "legacy SSH client authentication algorithm requires an explicit client-auth: LegacyMechanismException",
    ))
}

fn validate_public_key_structural(
    pk: &SshPublicKeyAuth,
) -> Result<&'static SshHostKeyBinding, SshError> {
    validate_username(&pk.username)?;
    let binding = find_client_auth_binding(false, &pk.key_algorithm).ok_or(
        SshError::Validation("ssh public-key algorithm is not in SSH_HOST_KEY_BINDINGS"),
    )?;
    if pk.public_key_sha512.as_bytes().iter().all(|&b| b == 0) {
        return Err(SshError::Validation(
            "ssh client public_key_sha512 must not be all-zero",
        ));
    }
    let wire_key_type = validate_plain_public_key_blob(&pk.public_key_blob)?;
    if wire_key_type != binding.wire_key_type {
        return Err(SshError::Validation(
            "ssh client public_key_blob wire type does not match configured key_algorithm",
        ));
    }
    let blob_sha512 = try_sha512(&pk.public_key_blob)
        .map_err(|_| SshError::Validation("failed to hash ssh client public_key_blob"))?;
    if blob_sha512 != pk.public_key_sha512 {
        return Err(SshError::Validation(
            "ssh client public_key_sha512 does not match public_key_blob digest",
        ));
    }
    Ok(binding)
}

fn parse_and_validate_user_cert(
    uc: &SshUserCertificateAuth,
) -> Result<(&'static SshHostKeyBinding, OpenSshCertificate, Sha512Digest), SshError> {
    validate_username(&uc.username)?;
    let binding = find_client_auth_binding(true, &uc.cert_algorithm).ok_or(
        SshError::Validation("ssh user certificate algorithm is not in SSH_HOST_KEY_BINDINGS"),
    )?;
    if uc.ca_public_key_sha512.as_bytes().iter().all(|&b| b == 0) {
        return Err(SshError::Validation(
            "ssh User CA digest must not be all-zero",
        ));
    }
    let cert = OpenSshCertificate::parse_inner(&uc.cert_blob).map_err(SshError::Validation)?;
    if cert.cert_type != OPENSSH_CERT_TYPE_USER {
        return Err(SshError::Validation(
            "ssh user certificate must have SSH_CERT_TYPE_USER (1)",
        ));
    }
    if cert.cert_algorithm != binding.wire_key_type {
        return Err(SshError::Validation(
            "ssh user certificate wire type does not match configured cert_algorithm",
        ));
    }
    if cert.signature_key_sha512 != uc.ca_public_key_sha512 {
        return Err(SshError::Validation(
            "ssh user certificate issuing CA key digest does not match ca_public_key_sha512",
        ));
    }
    if !cert.valid_principals.iter().any(|p| p == &uc.username) {
        return Err(SshError::Validation(
            "ssh user certificate does not authorize configured username",
        ));
    }
    if !cert.critical_options.is_empty() {
        return Err(SshError::Validation(
            "ssh user certificate contains unrecognized critical options",
        ));
    }
    if cert.valid_before <= cert.valid_after {
        return Err(SshError::Validation(
            "ssh user certificate validity window must satisfy valid_before > valid_after",
        ));
    }
    if cert.valid_before - cert.valid_after > MAX_USER_CERT_LIFETIME_SECS {
        return Err(SshError::Validation(
            "ssh user certificate validity exceeds 1-hour maximum lifetime",
        ));
    }
    let cert_sha512 = try_sha512(&uc.cert_blob)
        .map_err(|_| SshError::Validation("failed to hash ssh user certificate blob"))?;
    Ok((binding, cert, cert_sha512))
}

/// Validate structural integrity of `mechanism` against [`SSH_HOST_KEY_BINDINGS`] without
/// enforcing the default-vs-legacy allowlist gate, returning the parsed user-certificate validity
/// span in seconds (`Some(valid_before - valid_after)`) for [`SshAuthMechanism::UserCertificate`]
/// or `None` for [`SshAuthMechanism::PublicKey`].
///
/// Used by [`crate::connector::SshConnectorConfig`] constructors to validate both structural
/// integrity and clock-uncertainty compatibility prior to acquiring a live
/// [`munio_execution::VerifiedTransportAppraisal`]; live acquisition still enforces
/// [`validate_auth_mechanism_with_legacy`] against `appraisal.legacy_algorithm_allowlist()`.
pub(crate) fn validate_auth_mechanism_structural(
    mechanism: &SshAuthMechanism,
) -> Result<Option<u64>, SshError> {
    match mechanism {
        SshAuthMechanism::Password => Err(SshError::LegacyMechanismRefused(
            "SSH password authentication is prohibited",
        )),
        SshAuthMechanism::KeyboardInteractive => Err(SshError::LegacyMechanismRefused(
            "SSH keyboard-interactive authentication is prohibited",
        )),
        SshAuthMechanism::None => Err(SshError::LegacyMechanismRefused(
            "SSH `none` authentication is prohibited",
        )),
        SshAuthMechanism::PublicKey(pk) => {
            validate_public_key_structural(pk)?;
            Ok(None)
        }
        SshAuthMechanism::UserCertificate(uc) => {
            let (_, cert, _) = parse_and_validate_user_cert(uc)?;
            Ok(Some(cert.valid_before - cert.valid_after))
        }
    }
}

/// Validate `mechanism` under default modern-only policy (`legacy_allowlist = &[]`) and fail
/// closed on password, keyboard-interactive, `none`, and non-default legacy algorithms.
///
/// # Errors
///
/// Returns [`SshError::LegacyMechanismRefused`] for prohibited methods or legacy client
/// algorithms requiring an exception, [`SshError::Wire`] if a public-key wire blob is malformed,
/// or [`SshError::Validation`] if username, key/certificate binding, user certificate wire
/// parsing, digest, CA pin, principals, critical options, or lifetime bounds are invalid.
pub fn validate_auth_mechanism(mechanism: &SshAuthMechanism) -> Result<(), SshError> {
    validate_auth_mechanism_with_legacy(mechanism, &[])
}

pub(crate) fn validate_auth_mechanism_default_with_span(
    mechanism: &SshAuthMechanism,
) -> Result<Option<u64>, SshError> {
    validate_auth_mechanism_with_legacy_inner(mechanism, &[])
}

/// Validate `mechanism` against [`SSH_HOST_KEY_BINDINGS`] and `legacy_allowlist`, failing closed
/// on password, keyboard-interactive, `none`, and any legacy algorithm not explicitly present in
/// `legacy_allowlist`.
///
/// # Errors
///
/// Returns [`SshError::LegacyMechanismRefused`], [`SshError::Wire`], or [`SshError::Validation`].
pub fn validate_auth_mechanism_with_legacy(
    mechanism: &SshAuthMechanism,
    legacy_allowlist: &[String],
) -> Result<(), SshError> {
    validate_auth_mechanism_with_legacy_inner(mechanism, legacy_allowlist).map(|_| ())
}

fn validate_auth_mechanism_with_legacy_inner(
    mechanism: &SshAuthMechanism,
    legacy_allowlist: &[String],
) -> Result<Option<u64>, SshError> {
    match mechanism {
        SshAuthMechanism::Password => Err(SshError::LegacyMechanismRefused(
            "SSH password authentication is prohibited",
        )),
        SshAuthMechanism::KeyboardInteractive => Err(SshError::LegacyMechanismRefused(
            "SSH keyboard-interactive authentication is prohibited",
        )),
        SshAuthMechanism::None => Err(SshError::LegacyMechanismRefused(
            "SSH `none` authentication is prohibited",
        )),
        SshAuthMechanism::PublicKey(pk) => {
            let binding = validate_public_key_structural(pk)?;
            check_client_binding_admitted(binding, legacy_allowlist)?;
            Ok(None)
        }
        SshAuthMechanism::UserCertificate(uc) => {
            let (binding, cert, _) = parse_and_validate_user_cert(uc)?;
            check_client_binding_admitted(binding, legacy_allowlist)?;
            Ok(Some(cert.valid_before - cert.valid_after))
        }
    }
}

/// Build the exact RFC 4252 §7 `SSH_MSG_USERAUTH_REQUEST` public-key signing payload bound to
/// the live negotiated SSH `session_id` (`H`):
///
/// `string session_id || byte 50 || string username || string "ssh-connection" ||`
/// `string "publickey" || boolean TRUE || string algorithm || string key_or_cert_blob`.
///
/// Structurally validates `mechanism` first, rejecting prohibited authentication methods
/// (`Password`, `KeyboardInteractive`, `None`) with [`SshError::LegacyMechanismRefused`].
///
/// **Policy boundary:** This helper performs structural validation and RFC 4252 wire
/// serialization only (allowing structurally valid legacy client algorithms so authorized legacy
/// sessions can sign their payload). Callers must separately enforce default vs legacy client
/// algorithm authorization (for example via [`crate::SshConnectorConfig`] and
/// [`munio_execution::VerifiedTransportAppraisal::legacy_algorithm_allowlist`]) before signing or
/// authenticating.
///
/// # Errors
///
/// Returns [`SshError::LegacyMechanismRefused`], [`SshError::Validation`], or [`SshError::Wire`].
pub fn build_rfc4252_publickey_signing_payload(
    session_id: &SshSessionId,
    mechanism: &SshAuthMechanism,
) -> Result<Vec<u8>, SshError> {
    validate_auth_mechanism_structural(mechanism)?;
    let (username, algorithm, blob): (&str, &str, &[u8]) = match mechanism {
        SshAuthMechanism::PublicKey(pk) => (&pk.username, &pk.key_algorithm, &pk.public_key_blob),
        SshAuthMechanism::UserCertificate(uc) => (&uc.username, &uc.cert_algorithm, &uc.cert_blob),
        SshAuthMechanism::Password
        | SshAuthMechanism::KeyboardInteractive
        | SshAuthMechanism::None => {
            return Err(SshError::LegacyMechanismRefused(
                "prohibited SSH authentication mechanism cannot produce an RFC 4252 publickey payload",
            ));
        }
    };
    let mut w = SshWireWriter::new();
    w.write_bytes(session_id.as_bytes())?;
    w.write_u8(SSH_MSG_USERAUTH_REQUEST);
    w.write_bytes(username.as_bytes())?;
    w.write_bytes(b"ssh-connection")?;
    w.write_bytes(b"publickey")?;
    w.write_bool(true);
    w.write_bytes(algorithm.as_bytes())?;
    w.write_bytes(blob)?;
    Ok(w.into_bytes())
}

/// Cryptographic verifier hook for OpenSSH user-certificate (`SSH_CERT_TYPE_USER`) User CA
/// signatures.
///
/// Implementations must verify `signature` over `signed_bytes` (all certificate fields preceding
/// the trailing `signature` string) using `ca_key_blob` under `signature_algorithm`, failing
/// closed on any algorithm mismatch, malformed key/signature encoding, or invalid signature.
pub trait SshUserCaVerifier {
    /// Verify the User CA signature over `signed_bytes` using `ca_key_blob` and
    /// `signature_algorithm`.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::AuthFailed`] if signature verification fails.
    fn verify_user_cert_signature(
        &self,
        ca_key_blob: &[u8],
        signature_algorithm: &str,
        signed_bytes: &[u8],
        signature: &[u8],
    ) -> Result<(), SshError>;
}

/// Verify that `mechanism` is admitted under `legacy_allowlist`, binds cleanly to `credential`,
/// that `credential` is active within
/// `[now_unix - clock_uncertainty_secs, now_unix + clock_uncertainty_secs]`, and (for user
/// certificates) that the certificate passes full wire validation, cryptographic User CA
/// signature verification via `user_ca_verifier`, and is active under the same conservative clock
/// uncertainty.
///
/// Returns `Ok(Some((valid_after, valid_before)))` for [`SshAuthMechanism::UserCertificate`] so
/// the caller can enforce session-lifetime revalidation and exec deadline capping, or `Ok(None)`
/// for [`SshAuthMechanism::PublicKey`].
///
/// # Errors
///
/// Returns [`SshError::LegacyMechanismRefused`] or [`SshError::AuthFailed`].
pub fn verify_credential_binding<U: SshUserCaVerifier>(
    mechanism: &SshAuthMechanism,
    credential: &BoundCredential,
    now_unix: u64,
    clock_uncertainty_secs: u64,
    legacy_allowlist: &[String],
    user_ca_verifier: &U,
) -> Result<Option<(u64, u64)>, SshError> {
    match mechanism {
        SshAuthMechanism::Password
        | SshAuthMechanism::KeyboardInteractive
        | SshAuthMechanism::None => Err(SshError::LegacyMechanismRefused(
            "prohibited SSH authentication mechanism cannot bind credentials",
        )),
        SshAuthMechanism::PublicKey(pk) => {
            let binding = validate_public_key_structural(pk).map_err(|_| {
                SshError::AuthFailed("ssh public-key auth failed structural policy validation")
            })?;
            check_client_binding_admitted(binding, legacy_allowlist)?;
            if credential.material_digest() != pk.public_key_sha512 {
                return Err(SshError::AuthFailed(
                    "step-bound credential digest does not match configured SSH public key",
                ));
            }
            credential
                .verify_validity_window_with_uncertainty(now_unix, clock_uncertainty_secs)
                .map_err(|_| {
                    SshError::AuthFailed("step-bound credential is expired or not yet active")
                })?;
            Ok(None)
        }
        SshAuthMechanism::UserCertificate(uc) => {
            let (binding, cert, cert_sha512) = parse_and_validate_user_cert(uc).map_err(|_| {
                SshError::AuthFailed("ssh user certificate failed structural policy validation")
            })?;
            check_client_binding_admitted(binding, legacy_allowlist)?;
            if credential.material_digest() != cert_sha512 {
                return Err(SshError::AuthFailed(
                    "step-bound credential digest does not match configured SSH user certificate",
                ));
            }
            user_ca_verifier
                .verify_user_cert_signature(
                    &cert.signature_key,
                    &cert.signature_algorithm,
                    &cert.signed_bytes,
                    &cert.signature,
                )
                .map_err(|_| {
                    SshError::AuthFailed(
                        "ssh user certificate User CA signature verification failed",
                    )
                })?;
            credential
                .verify_validity_window_with_uncertainty(now_unix, clock_uncertainty_secs)
                .map_err(|_| {
                    SshError::AuthFailed("step-bound credential is expired or not yet active")
                })?;
            check_cert_validity_window(
                cert.valid_after,
                cert.valid_before,
                MAX_USER_CERT_LIFETIME_SECS,
                now_unix,
                clock_uncertainty_secs,
            )
            .map_err(|_| {
                SshError::AuthFailed("ssh user certificate is expired or not yet active")
            })?;
            Ok(Some((cert.valid_after, cert.valid_before)))
        }
    }
}

/// Ephemeral session-bound SSH authentication material (for example a signed `userauth` request
/// blob bound to the negotiated SSH `session_id`) backed by [`SecretVec`].
///
/// Non-cloneable, redacted in [`fmt::Debug`], and scrubbed on [`Drop`].
pub struct SshAuthToken {
    bytes: SecretVec,
}

impl SshAuthToken {
    /// Wrap non-empty, bounded ephemeral SSH authentication material in a zeroizing [`SecretVec`].
    ///
    /// # Errors
    ///
    /// Returns [`SshError::AuthFailed`] if `bytes` is empty or exceeds
    /// [`MAX_SSH_AUTH_TOKEN_BYTES`].
    pub fn new(bytes: Vec<u8>) -> Result<Self, SshError> {
        let secret = SecretVec::new(bytes);
        if secret.is_empty() || secret.len() > MAX_SSH_AUTH_TOKEN_BYTES {
            return Err(SshError::AuthFailed(
                "ssh authentication token must be 1..=16384 bytes",
            ));
        }
        Ok(Self { bytes: secret })
    }

    /// Borrow the ephemeral authentication bytes for outbound wire framing.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// Length in bytes of the wrapped ephemeral authentication token.
    #[expect(
        clippy::len_without_is_empty,
        reason = "SshAuthToken is guaranteed non-empty by SshAuthToken::new"
    )]
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }
}

impl fmt::Debug for SshAuthToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SshAuthToken([REDACTED])")
    }
}

/// Pluggable authentication signer/provider invoked strictly **after** live SSH KEX floor and
/// zero-TOFU host identity verification succeed.
pub trait SshAuthProvider {
    /// Produce a session-bound [`SshAuthToken`] bound to `mechanism`, the live negotiated SSH
    /// [`SshSessionId`] (carrying raw exchange hash `H` for RFC 4252 §7 signing via
    /// [`build_rfc4252_publickey_signing_payload`] and its canonical `SHA-512(H)` digest), and
    /// the step-scoped `credential`.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::AuthFailed`] or [`SshError::LegacyMechanismRefused`].
    fn acquire_auth_token(
        &mut self,
        mechanism: &SshAuthMechanism,
        session_id: &SshSessionId,
        credential: &BoundCredential,
    ) -> Result<SshAuthToken, SshError>;
}

#[cfg(test)]
mod tests {
    use munio_contracts::ids::TenantId;

    use crate::host_identity::{MAX_HOST_CERT_BYTES, encode_ssh_signature_blob};
    use crate::wire::SshWireReader;

    use super::*;

    fn compute_test_user_ca_sig(
        ca_key_blob: &[u8],
        signed_bytes: &[u8],
    ) -> Result<Vec<u8>, SshError> {
        let mut msg = Vec::with_capacity(ca_key_blob.len() + signed_bytes.len());
        msg.extend_from_slice(ca_key_blob);
        msg.extend_from_slice(signed_bytes);
        let mac = try_sha512(&msg)
            .map_err(|_| SshError::AuthFailed("failed to compute test user CA signature"))?;
        encode_ssh_signature_blob("ssh-ed25519", mac.as_bytes())
    }

    fn resign_test_user_cert(raw_blob: &[u8]) -> Result<Vec<u8>, SshError> {
        let parsed = OpenSshCertificate::parse(raw_blob)?;
        let real_sig = compute_test_user_ca_sig(&parsed.signature_key, &parsed.signed_bytes)?;
        let mut w = SshWireWriter::new();
        w.write_raw(&parsed.signed_bytes);
        w.write_bytes(&real_sig)?;
        Ok(w.into_bytes())
    }

    struct TestUserCaVerifier;

    impl SshUserCaVerifier for TestUserCaVerifier {
        fn verify_user_cert_signature(
            &self,
            ca_key_blob: &[u8],
            signature_algorithm: &str,
            signed_bytes: &[u8],
            signature: &[u8],
        ) -> Result<(), SshError> {
            if signature_algorithm != "ssh-ed25519" {
                return Err(SshError::AuthFailed("unexpected test user CA sig alg"));
            }
            let expected = compute_test_user_ca_sig(ca_key_blob, signed_bytes)?;
            if signature == expected.as_slice() {
                Ok(())
            } else {
                Err(SshError::AuthFailed("test user CA signature mismatch"))
            }
        }
    }

    fn digest(byte: u8) -> Sha512Digest {
        Sha512Digest::from_bytes([byte; 64])
    }

    fn sample_credential(
        material: Sha512Digest,
    ) -> Result<BoundCredential, Box<dyn std::error::Error>> {
        let tenant = TenantId::parse("11111111-2222-4333-8444-555555555555")?;
        Ok(BoundCredential::new(
            tenant,
            "op-ssh-unit".to_owned(),
            "lease-ssh-unit".to_owned(),
            digest(0x22),
            "action-ssh-unit".to_owned(),
            "host-linux-01".to_owned(),
            1_700_000_000,
            1_700_003_000,
            material,
        )?)
    }

    #[test]
    fn username_validation_boundaries() {
        for ok in ["munio_agent", "_svc.01", "Admin-User_2"] {
            assert_eq!(validate_username(ok), Ok(()));
        }
        let max_name = format!("a{}", "b".repeat(MAX_SSH_USERNAME_LEN - 1));
        assert_eq!(validate_username(&max_name), Ok(()));
        assert!(validate_username(&format!("{max_name}c")).is_err());

        for bad in [
            "",
            "-flag",
            ".hidden",
            "0numeric",
            "user@host",
            "user name",
            "user;id",
            "user/path",
            "a..b",
            "user\n",
        ] {
            assert!(validate_username(bad).is_err(), "must reject {bad:?}");
        }
    }

    #[test]
    fn legacy_auth_methods_are_unconditionally_refused() -> Result<(), Box<dyn std::error::Error>> {
        let cred = sample_credential(digest(0x33))?;
        for mech in [
            SshAuthMechanism::Password,
            SshAuthMechanism::KeyboardInteractive,
            SshAuthMechanism::None,
        ] {
            assert!(matches!(
                validate_auth_mechanism(&mech),
                Err(SshError::LegacyMechanismRefused(_))
            ));
            assert!(matches!(
                validate_auth_mechanism_structural(&mech),
                Err(SshError::LegacyMechanismRefused(_))
            ));
            assert_eq!(mech.expected_material_digest(), None);
            assert_eq!(mech.username(), None);
            assert!(matches!(
                verify_credential_binding(&mech, &cred, 1_700_000_500, 0, &[], &TestUserCaVerifier,),
                Err(SshError::LegacyMechanismRefused(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn public_key_and_user_certificate_validation_and_binding()
    -> Result<(), Box<dyn std::error::Error>> {
        let ed_blob = crate::host_identity::encode_ed25519_public_key_blob(&[0x44; 32])?;
        let ed_sha512 = try_sha512(&ed_blob)?;
        let pk = SshAuthMechanism::PublicKey(SshPublicKeyAuth {
            username: "munio_svc".to_owned(),
            key_algorithm: "ssh-ed25519".to_owned(),
            public_key_blob: ed_blob.clone(),
            public_key_sha512: ed_sha512,
        });
        assert_eq!(validate_auth_mechanism(&pk), Ok(()));
        assert_eq!(validate_auth_mechanism_structural(&pk), Ok(None));
        assert_eq!(pk.username(), Some("munio_svc"));
        assert_eq!(pk.expected_material_digest(), Some(ed_sha512));
        let pk_cred = sample_credential(ed_sha512)?;
        assert_eq!(
            verify_credential_binding(&pk, &pk_cred, 1_700_000_500, 0, &[], &TestUserCaVerifier),
            Ok(None)
        );
        // PublicKey enforces BoundCredential validity window and clock uncertainty.
        assert_eq!(
            verify_credential_binding(&pk, &pk_cred, 1_700_000_000, 0, &[], &TestUserCaVerifier),
            Ok(None)
        );
        assert_eq!(
            verify_credential_binding(&pk, &pk_cred, 1_700_002_999, 0, &[], &TestUserCaVerifier),
            Ok(None)
        );
        assert!(matches!(
            verify_credential_binding(&pk, &pk_cred, 1_699_999_999, 0, &[], &TestUserCaVerifier),
            Err(SshError::AuthFailed(_))
        ));
        assert!(matches!(
            verify_credential_binding(&pk, &pk_cred, 1_700_003_000, 0, &[], &TestUserCaVerifier),
            Err(SshError::AuthFailed(_))
        ));
        assert_eq!(
            verify_credential_binding(&pk, &pk_cred, 1_700_000_030, 30, &[], &TestUserCaVerifier),
            Ok(None)
        );
        assert!(matches!(
            verify_credential_binding(&pk, &pk_cred, 1_700_000_029, 30, &[], &TestUserCaVerifier),
            Err(SshError::AuthFailed(_))
        ));
        assert_eq!(
            verify_credential_binding(&pk, &pk_cred, 1_700_002_969, 30, &[], &TestUserCaVerifier),
            Ok(None)
        );
        assert!(matches!(
            verify_credential_binding(&pk, &pk_cred, 1_700_002_970, 30, &[], &TestUserCaVerifier),
            Err(SshError::AuthFailed(_))
        ));
        assert!(matches!(
            verify_credential_binding(&pk, &pk_cred, 5, 10, &[], &TestUserCaVerifier),
            Err(SshError::AuthFailed(_))
        ));
        assert!(matches!(
            verify_credential_binding(&pk, &pk_cred, u64::MAX, 1, &[], &TestUserCaVerifier),
            Err(SshError::AuthFailed(_))
        ));
        assert!(matches!(
            verify_credential_binding(
                &pk,
                &sample_credential(digest(0x99))?,
                1_700_000_500,
                0,
                &[],
                &TestUserCaVerifier,
            ),
            Err(SshError::AuthFailed(_))
        ));

        // Weak ssh-rsa SHA-1 rejected even with allowlist.
        let bad_pk_alg = SshAuthMechanism::PublicKey(SshPublicKeyAuth {
            username: "munio_svc".to_owned(),
            key_algorithm: "ssh-rsa".to_owned(),
            public_key_blob: ed_blob.clone(),
            public_key_sha512: ed_sha512,
        });
        assert!(validate_auth_mechanism(&bad_pk_alg).is_err());
        assert!(validate_auth_mechanism_with_legacy(&bad_pk_alg, &["ssh-rsa".to_owned()]).is_err());

        // Trailing bytes after an otherwise valid Ed25519 key blob must be rejected, and
        // MAX_HOST_CERT_BYTES + 1 / + 2 blobs fail closed even with a matching digest.
        let mut trailing_blob = ed_blob.clone();
        trailing_blob.push(0x00);
        let trailing_sha512 = try_sha512(&trailing_blob)?;
        let trailing_pk = SshAuthMechanism::PublicKey(SshPublicKeyAuth {
            username: "munio_svc".to_owned(),
            key_algorithm: "ssh-ed25519".to_owned(),
            public_key_blob: trailing_blob,
            public_key_sha512: trailing_sha512,
        });
        assert!(matches!(
            validate_auth_mechanism(&trailing_pk),
            Err(SshError::Wire(_))
        ));

        let mut over_max_1 = ed_blob.clone();
        over_max_1.resize(MAX_HOST_CERT_BYTES + 1, 0x00);
        let over_max_1_sha512 = try_sha512(&over_max_1)?;
        let mut over_max_2 = ed_blob.clone();
        over_max_2.resize(MAX_HOST_CERT_BYTES + 2, 0x00);
        let over_max_2_sha512 = try_sha512(&over_max_2)?;

        // Zero digest, empty/oversized blob, mismatched wire type, and mismatched digest rejected.
        for bad_pk in [
            SshPublicKeyAuth {
                username: "munio_svc".to_owned(),
                key_algorithm: "ssh-ed25519".to_owned(),
                public_key_blob: ed_blob.clone(),
                public_key_sha512: Sha512Digest::from_bytes([0u8; 64]),
            },
            SshPublicKeyAuth {
                username: "munio_svc".to_owned(),
                key_algorithm: "ssh-ed25519".to_owned(),
                public_key_blob: Vec::new(),
                public_key_sha512: ed_sha512,
            },
            SshPublicKeyAuth {
                username: "munio_svc".to_owned(),
                key_algorithm: "ssh-ed25519".to_owned(),
                public_key_blob: over_max_1,
                public_key_sha512: over_max_1_sha512,
            },
            SshPublicKeyAuth {
                username: "munio_svc".to_owned(),
                key_algorithm: "ssh-ed25519".to_owned(),
                public_key_blob: over_max_2,
                public_key_sha512: over_max_2_sha512,
            },
            SshPublicKeyAuth {
                username: "munio_svc".to_owned(),
                key_algorithm: "ecdsa-sha2-nistp384".to_owned(),
                public_key_blob: ed_blob.clone(),
                public_key_sha512: ed_sha512,
            },
            SshPublicKeyAuth {
                username: "munio_svc".to_owned(),
                key_algorithm: "ssh-ed25519".to_owned(),
                public_key_blob: ed_blob,
                public_key_sha512: digest(0x99),
            },
        ] {
            let mech = SshAuthMechanism::PublicKey(bad_pk);
            assert!(validate_auth_mechanism(&mech).is_err());
            assert!(matches!(
                verify_credential_binding(
                    &mech,
                    &pk_cred,
                    1_700_000_500,
                    0,
                    &[],
                    &TestUserCaVerifier,
                ),
                Err(SshError::AuthFailed(_))
            ));
        }

        // Legacy client public-key algorithm (`rsa-sha2-512` with canonical positive odd 2048-bit
        // `ssh-rsa` wire blob) requires an explicit `client-auth:rsa-sha2-512` allowlist entry
        // (bare `"rsa-sha2-512"` is strictly rejected so host-key exceptions cannot silently open
        // legacy client auth).
        let mut bad_rsa_neg_w = crate::wire::SshWireWriter::new();
        bad_rsa_neg_w.write_bytes(b"ssh-rsa")?;
        bad_rsa_neg_w.write_bytes(&[0x01, 0x00, 0x01])?;
        bad_rsa_neg_w.write_bytes(&[0x80; 256])?;
        let bad_rsa_neg = bad_rsa_neg_w.into_bytes();
        let bad_rsa_neg_pk = SshAuthMechanism::PublicKey(SshPublicKeyAuth {
            username: "munio_svc".to_owned(),
            key_algorithm: "rsa-sha2-512".to_owned(),
            public_key_sha512: try_sha512(&bad_rsa_neg)?,
            public_key_blob: bad_rsa_neg,
        });
        assert!(matches!(
            validate_auth_mechanism_structural(&bad_rsa_neg_pk),
            Err(SshError::Wire(_))
        ));

        let mut rsa_2048_n = vec![0x00u8; 257];
        rsa_2048_n[1] = 0x80;
        rsa_2048_n[256] = 0x01;
        let mut rsa_blob_w = crate::wire::SshWireWriter::new();
        rsa_blob_w.write_bytes(b"ssh-rsa")?;
        rsa_blob_w.write_bytes(&[0x01, 0x00, 0x01])?;
        rsa_blob_w.write_bytes(&rsa_2048_n)?;
        let rsa_blob = rsa_blob_w.into_bytes();
        let rsa_sha512 = try_sha512(&rsa_blob)?;
        let rsa_pk = SshAuthMechanism::PublicKey(SshPublicKeyAuth {
            username: "munio_svc".to_owned(),
            key_algorithm: "rsa-sha2-512".to_owned(),
            public_key_blob: rsa_blob,
            public_key_sha512: rsa_sha512,
        });
        assert_eq!(validate_auth_mechanism_structural(&rsa_pk), Ok(None));
        assert_eq!(
            rsa_pk.legacy_client_auth_token().as_deref(),
            Some("client-auth:rsa-sha2-512")
        );
        assert_eq!(pk.legacy_client_auth_token(), None);
        assert!(matches!(
            validate_auth_mechanism(&rsa_pk),
            Err(SshError::LegacyMechanismRefused(_))
        ));
        // Bare host-key entry must NOT authorize legacy client auth.
        assert!(matches!(
            validate_auth_mechanism_with_legacy(&rsa_pk, &["rsa-sha2-512".to_owned()]),
            Err(SshError::LegacyMechanismRefused(_))
        ));
        assert_eq!(
            validate_auth_mechanism_with_legacy(&rsa_pk, &["client-auth:rsa-sha2-512".to_owned()]),
            Ok(())
        );
        let rsa_cred = sample_credential(rsa_sha512)?;
        assert!(matches!(
            verify_credential_binding(
                &rsa_pk,
                &rsa_cred,
                1_700_000_500,
                0,
                &[],
                &TestUserCaVerifier,
            ),
            Err(SshError::LegacyMechanismRefused(_))
        ));
        assert!(matches!(
            verify_credential_binding(
                &rsa_pk,
                &rsa_cred,
                1_700_000_500,
                0,
                &["rsa-sha2-512".to_owned()],
                &TestUserCaVerifier,
            ),
            Err(SshError::LegacyMechanismRefused(_))
        ));
        assert_eq!(
            verify_credential_binding(
                &rsa_pk,
                &rsa_cred,
                1_700_000_500,
                0,
                &["client-auth:rsa-sha2-512".to_owned()],
                &TestUserCaVerifier,
            ),
            Ok(None)
        );

        // Valid short-lived user certificate built as a real OpenSSH v01 wire blob with valid
        // Ed25519 CA public key and canonical SSH signature bound to `signed_bytes`.
        let ca_key_vec = crate::host_identity::encode_ed25519_public_key_blob(&[0x77; 32])?;
        let ca_key = ca_key_vec.as_slice();
        let other_ca_key_vec = crate::host_identity::encode_ed25519_public_key_blob(&[0x88; 32])?;
        let ca_sig_placeholder =
            crate::host_identity::encode_ssh_signature_blob("ssh-ed25519", b"user-ca-sig")?;
        let ca_digest = try_sha512(ca_key)?;
        let make_user_cert_blob = |cert_type: u32,
                                   principals: &[&str],
                                   valid_after: u64,
                                   valid_before: u64,
                                   crit: &[(&str, &[u8])],
                                   issuing_ca: &[u8]|
         -> Result<Vec<u8>, SshError> {
            let mut state: u64 = 0x5553_4552_4345_5254 ^ u64::from(cert_type) ^ valid_after;
            let mut cert_nonce = Vec::with_capacity(32);
            while cert_nonce.len() < 32 {
                state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                cert_nonce.extend_from_slice(&(z ^ (z >> 31)).to_le_bytes());
            }
            let unsigned = OpenSshCertificate::encode_ed25519_cert_v01(
                &cert_nonce,
                &[0x11; 32],
                7,
                cert_type,
                "user-cert-1",
                principals,
                valid_after,
                valid_before,
                crit,
                &[],
                issuing_ca,
                &ca_sig_placeholder,
            )?;
            resign_test_user_cert(&unsigned)
        };
        let valid_blob = make_user_cert_blob(
            OPENSSH_CERT_TYPE_USER,
            &["munio_svc"],
            1_700_000_000,
            1_700_000_000 + MAX_USER_CERT_LIFETIME_SECS,
            &[],
            ca_key,
        )?;
        let valid_blob_sha512 = try_sha512(&valid_blob)?;

        let uc = SshAuthMechanism::UserCertificate(SshUserCertificateAuth {
            username: "munio_svc".to_owned(),
            cert_algorithm: "ssh-ed25519-cert-v01@openssh.com".to_owned(),
            cert_blob: valid_blob.clone(),
            ca_public_key_sha512: ca_digest,
        });
        assert_eq!(validate_auth_mechanism(&uc), Ok(()));
        assert_eq!(
            validate_auth_mechanism_structural(&uc),
            Ok(Some(MAX_USER_CERT_LIFETIME_SECS))
        );
        assert_eq!(uc.username(), Some("munio_svc"));
        assert_eq!(uc.expected_material_digest(), Some(valid_blob_sha512));
        let cred_long = BoundCredential::new(
            TenantId::parse("11111111-2222-4333-8444-555555555555")?,
            "op-ssh-unit".to_owned(),
            "lease-ssh-unit".to_owned(),
            digest(0x22),
            "action-ssh-unit".to_owned(),
            "host-linux-01".to_owned(),
            1_700_000_000,
            1_700_000_000 + MAX_USER_CERT_LIFETIME_SECS,
            valid_blob_sha512,
        )?;
        let cred = sample_credential(valid_blob_sha512)?;
        let expected_bounds = Some((1_700_000_000, 1_700_000_000 + MAX_USER_CERT_LIFETIME_SECS));
        assert_eq!(
            verify_credential_binding(&uc, &cred_long, 1_700_000_000, 0, &[], &TestUserCaVerifier,),
            Ok(expected_bounds)
        );
        assert_eq!(
            verify_credential_binding(
                &uc,
                &cred_long,
                1_700_000_000 + MAX_USER_CERT_LIFETIME_SECS - 1,
                0,
                &[],
                &TestUserCaVerifier,
            ),
            Ok(expected_bounds)
        );
        // Tampered User CA signature and tampered `signed_bytes` (e.g. modified key_id without
        // re-signing) both fail closed in `verify_credential_binding` even when the credential
        // digest matches the tampered cert blob.
        let parsed_valid_uc = OpenSshCertificate::parse(&valid_blob)?;
        let mut bad_sig_w = SshWireWriter::new();
        bad_sig_w.write_raw(&parsed_valid_uc.signed_bytes);
        bad_sig_w.write_bytes(&encode_ssh_signature_blob("ssh-ed25519", b"forged-sig")?)?;
        let bad_sig_blob = bad_sig_w.into_bytes();
        let bad_sig_uc = SshAuthMechanism::UserCertificate(SshUserCertificateAuth {
            username: "munio_svc".to_owned(),
            cert_algorithm: "ssh-ed25519-cert-v01@openssh.com".to_owned(),
            cert_blob: bad_sig_blob.clone(),
            ca_public_key_sha512: ca_digest,
        });
        let bad_sig_cred = sample_credential(try_sha512(&bad_sig_blob)?)?;
        assert_eq!(
            verify_credential_binding(
                &bad_sig_uc,
                &bad_sig_cred,
                1_700_000_500,
                0,
                &[],
                &TestUserCaVerifier,
            ),
            Err(SshError::AuthFailed(
                "ssh user certificate User CA signature verification failed",
            ))
        );
        let tampered_body_blob = OpenSshCertificate::encode_ed25519_cert_v01(
            &parsed_valid_uc.nonce,
            &[0x11; 32],
            8, // bumped serial without re-signing
            OPENSSH_CERT_TYPE_USER,
            "user-cert-1",
            &["munio_svc"],
            1_700_000_000,
            1_700_000_000 + MAX_USER_CERT_LIFETIME_SECS,
            &[],
            &[],
            ca_key,
            &parsed_valid_uc.signature,
        )?;
        let tampered_body_uc = SshAuthMechanism::UserCertificate(SshUserCertificateAuth {
            username: "munio_svc".to_owned(),
            cert_algorithm: "ssh-ed25519-cert-v01@openssh.com".to_owned(),
            cert_blob: tampered_body_blob.clone(),
            ca_public_key_sha512: ca_digest,
        });
        let tampered_body_cred = sample_credential(try_sha512(&tampered_body_blob)?)?;
        assert_eq!(
            verify_credential_binding(
                &tampered_body_uc,
                &tampered_body_cred,
                1_700_000_500,
                0,
                &[],
                &TestUserCaVerifier,
            ),
            Err(SshError::AuthFailed(
                "ssh user certificate User CA signature verification failed",
            ))
        );

        // Conservative clock uncertainty tightens both sides of user cert and credential window.
        assert_eq!(
            verify_credential_binding(&uc, &cred_long, 1_700_000_030, 30, &[], &TestUserCaVerifier,),
            Ok(expected_bounds)
        );
        assert!(matches!(
            verify_credential_binding(&uc, &cred_long, 1_700_000_029, 30, &[], &TestUserCaVerifier,),
            Err(SshError::AuthFailed(_))
        ));
        assert_eq!(
            verify_credential_binding(
                &uc,
                &cred_long,
                1_700_000_000 + MAX_USER_CERT_LIFETIME_SECS - 31,
                30,
                &[],
                &TestUserCaVerifier,
            ),
            Ok(expected_bounds)
        );
        assert!(matches!(
            verify_credential_binding(
                &uc,
                &cred_long,
                1_700_000_000 + MAX_USER_CERT_LIFETIME_SECS - 30,
                30,
                &[],
                &TestUserCaVerifier,
            ),
            Err(SshError::AuthFailed(_))
        ));
        assert!(matches!(
            verify_credential_binding(&uc, &cred_long, 1_699_999_999, 0, &[], &TestUserCaVerifier,),
            Err(SshError::AuthFailed(_))
        ));
        assert!(matches!(
            verify_credential_binding(
                &uc,
                &cred_long,
                1_700_000_000 + MAX_USER_CERT_LIFETIME_SECS,
                0,
                &[],
                &TestUserCaVerifier,
            ),
            Err(SshError::AuthFailed(_))
        ));
        // User certificate outliving BoundCredential (`cred` expires at +3000, cert at +3600)
        // must be rejected once BoundCredential expires.
        assert_eq!(
            verify_credential_binding(&uc, &cred, 1_700_002_999, 0, &[], &TestUserCaVerifier),
            Ok(expected_bounds)
        );
        assert!(matches!(
            verify_credential_binding(&uc, &cred, 1_700_003_000, 0, &[], &TestUserCaVerifier),
            Err(SshError::AuthFailed(_))
        ));
        assert!(matches!(
            verify_credential_binding(
                &uc,
                &sample_credential(digest(0xEE))?,
                1_700_000_500,
                0,
                &[],
                &TestUserCaVerifier,
            ),
            Err(SshError::AuthFailed(_))
        ));

        // Legacy user-certificate algorithm (`ecdsa-sha2-nistp256-cert-v01@openssh.com`) requires
        // explicit `client-auth:` legacy allowlist entry.
        let mut p256_w = crate::wire::SshWireWriter::new();
        p256_w.write_bytes(b"ecdsa-sha2-nistp256-cert-v01@openssh.com")?;
        p256_w.write_bytes(&[0xAB; 32])?;
        p256_w.write_bytes(b"nistp256")?;
        p256_w.write_bytes(&[0x04; 65])?;
        p256_w.write_u64(9);
        p256_w.write_u32(OPENSSH_CERT_TYPE_USER);
        p256_w.write_bytes(b"user-p256")?;
        let mut pw = crate::wire::SshWireWriter::new();
        pw.write_bytes(b"munio_svc")?;
        p256_w.write_bytes(&pw.into_bytes())?;
        p256_w.write_u64(1_700_000_000);
        p256_w.write_u64(1_700_003_600);
        p256_w.write_bytes(&[])?;
        p256_w.write_bytes(&[])?;
        p256_w.write_bytes(&[])?;
        p256_w.write_bytes(ca_key)?;
        p256_w.write_bytes(&ca_sig_placeholder)?;
        let p256_blob = resign_test_user_cert(&p256_w.into_bytes())?;
        let p256_sha512 = try_sha512(&p256_blob)?;
        let p256_uc = SshAuthMechanism::UserCertificate(SshUserCertificateAuth {
            username: "munio_svc".to_owned(),
            cert_algorithm: "ecdsa-sha2-nistp256-cert-v01@openssh.com".to_owned(),
            cert_blob: p256_blob,
            ca_public_key_sha512: ca_digest,
        });
        assert_eq!(
            validate_auth_mechanism_structural(&p256_uc),
            Ok(Some(3_600))
        );
        assert_eq!(
            p256_uc.legacy_client_auth_token().as_deref(),
            Some("client-auth:ecdsa-sha2-nistp256-cert-v01@openssh.com")
        );
        assert_eq!(uc.legacy_client_auth_token(), None);
        assert!(matches!(
            validate_auth_mechanism(&p256_uc),
            Err(SshError::LegacyMechanismRefused(_))
        ));
        assert!(matches!(
            validate_auth_mechanism_with_legacy(
                &p256_uc,
                &["ecdsa-sha2-nistp256-cert-v01@openssh.com".to_owned()],
            ),
            Err(SshError::LegacyMechanismRefused(_))
        ));
        assert_eq!(
            validate_auth_mechanism_with_legacy(
                &p256_uc,
                &["client-auth:ecdsa-sha2-nistp256-cert-v01@openssh.com".to_owned()],
            ),
            Ok(())
        );
        let p256_cred = sample_credential(p256_sha512)?;
        assert!(matches!(
            verify_credential_binding(
                &p256_uc,
                &p256_cred,
                1_700_000_500,
                0,
                &[],
                &TestUserCaVerifier,
            ),
            Err(SshError::LegacyMechanismRefused(_))
        ));
        assert!(matches!(
            verify_credential_binding(
                &p256_uc,
                &p256_cred,
                1_700_000_500,
                0,
                &["ecdsa-sha2-nistp256-cert-v01@openssh.com".to_owned()],
                &TestUserCaVerifier,
            ),
            Err(SshError::LegacyMechanismRefused(_))
        ));
        assert_eq!(
            verify_credential_binding(
                &p256_uc,
                &p256_cred,
                1_700_000_500,
                0,
                &["client-auth:ecdsa-sha2-nistp256-cert-v01@openssh.com".to_owned()],
                &TestUserCaVerifier,
            ),
            Ok(Some((1_700_000_000, 1_700_003_600)))
        );

        // RSA SHA-2 user certificate negotiated algorithm maps to wire `ssh-rsa-cert-v01@openssh.com`.
        assert_eq!(
            find_client_auth_binding(true, "rsa-sha2-512-cert-v01@openssh.com")
                .map(|b| b.wire_key_type),
            Some("ssh-rsa-cert-v01@openssh.com")
        );
        assert_eq!(
            find_client_auth_binding(true, "rsa-sha2-256-cert-v01@openssh.com")
                .map(|b| b.wire_key_type),
            Some("ssh-rsa-cert-v01@openssh.com")
        );
        assert_eq!(
            find_client_auth_binding(false, "rsa-sha2-512-cert-v01@openssh.com"),
            None
        );

        // Empty cert blob returns None for expected_material_digest.
        let empty_uc = SshAuthMechanism::UserCertificate(SshUserCertificateAuth {
            username: "munio_svc".to_owned(),
            cert_algorithm: "ssh-ed25519-cert-v01@openssh.com".to_owned(),
            cert_blob: Vec::new(),
            ca_public_key_sha512: ca_digest,
        });
        assert_eq!(empty_uc.expected_material_digest(), None);

        // Reject bad alg, zero CA digest, host cert masquerading as user cert, mismatched wire alg,
        // wrong CA, unauthorized principal, critical options, inverted window, overlong lifetime,
        // and unparseable blob.
        let host_type_blob = make_user_cert_blob(
            crate::host_identity::OPENSSH_CERT_TYPE_HOST,
            &["munio_svc"],
            100,
            200,
            &[],
            ca_key,
        )?;
        let wrong_ca_blob = make_user_cert_blob(
            OPENSSH_CERT_TYPE_USER,
            &["munio_svc"],
            100,
            200,
            &[],
            &other_ca_key_vec,
        )?;
        let wrong_principal_blob = make_user_cert_blob(
            OPENSSH_CERT_TYPE_USER,
            &["other_user"],
            100,
            200,
            &[],
            ca_key,
        )?;
        let crit_opt_blob = make_user_cert_blob(
            OPENSSH_CERT_TYPE_USER,
            &["munio_svc"],
            100,
            200,
            &[("force-command", b"id")],
            ca_key,
        )?;
        let inverted_blob = make_user_cert_blob(
            OPENSSH_CERT_TYPE_USER,
            &["munio_svc"],
            200,
            200,
            &[],
            ca_key,
        )?;
        let overlong_blob = make_user_cert_blob(
            OPENSSH_CERT_TYPE_USER,
            &["munio_svc"],
            100,
            100 + MAX_USER_CERT_LIFETIME_SECS + 1,
            &[],
            ca_key,
        )?;

        // All-zero User CA digest must be rejected before parsing the certificate blob.
        let zero_ca_uc = SshAuthMechanism::UserCertificate(SshUserCertificateAuth {
            username: "munio_svc".to_owned(),
            cert_algorithm: "ssh-ed25519-cert-v01@openssh.com".to_owned(),
            cert_blob: b"not-a-cert".to_vec(),
            ca_public_key_sha512: Sha512Digest::from_bytes([0u8; 64]),
        });
        assert_eq!(
            validate_auth_mechanism(&zero_ca_uc),
            Err(SshError::Validation(
                "ssh User CA digest must not be all-zero"
            ))
        );

        for bad_uc in [
            SshUserCertificateAuth {
                username: "munio_svc".to_owned(),
                cert_algorithm: "ssh-rsa-cert-v01@openssh.com".to_owned(),
                cert_blob: valid_blob.clone(),
                ca_public_key_sha512: ca_digest,
            },
            SshUserCertificateAuth {
                username: "munio_svc".to_owned(),
                cert_algorithm: "ecdsa-sha2-nistp384-cert-v01@openssh.com".to_owned(),
                cert_blob: valid_blob.clone(),
                ca_public_key_sha512: ca_digest,
            },
            SshUserCertificateAuth {
                username: "munio_svc".to_owned(),
                cert_algorithm: "ssh-ed25519-cert-v01@openssh.com".to_owned(),
                cert_blob: valid_blob,
                ca_public_key_sha512: Sha512Digest::from_bytes([0u8; 64]),
            },
            SshUserCertificateAuth {
                username: "munio_svc".to_owned(),
                cert_algorithm: "ssh-ed25519-cert-v01@openssh.com".to_owned(),
                cert_blob: b"garbage".to_vec(),
                ca_public_key_sha512: ca_digest,
            },
            SshUserCertificateAuth {
                username: "munio_svc".to_owned(),
                cert_algorithm: "ssh-ed25519-cert-v01@openssh.com".to_owned(),
                cert_blob: host_type_blob,
                ca_public_key_sha512: ca_digest,
            },
            SshUserCertificateAuth {
                username: "munio_svc".to_owned(),
                cert_algorithm: "ssh-ed25519-cert-v01@openssh.com".to_owned(),
                cert_blob: wrong_ca_blob,
                ca_public_key_sha512: ca_digest,
            },
            SshUserCertificateAuth {
                username: "munio_svc".to_owned(),
                cert_algorithm: "ssh-ed25519-cert-v01@openssh.com".to_owned(),
                cert_blob: wrong_principal_blob,
                ca_public_key_sha512: ca_digest,
            },
            SshUserCertificateAuth {
                username: "munio_svc".to_owned(),
                cert_algorithm: "ssh-ed25519-cert-v01@openssh.com".to_owned(),
                cert_blob: crit_opt_blob,
                ca_public_key_sha512: ca_digest,
            },
            SshUserCertificateAuth {
                username: "munio_svc".to_owned(),
                cert_algorithm: "ssh-ed25519-cert-v01@openssh.com".to_owned(),
                cert_blob: inverted_blob,
                ca_public_key_sha512: ca_digest,
            },
            SshUserCertificateAuth {
                username: "munio_svc".to_owned(),
                cert_algorithm: "ssh-ed25519-cert-v01@openssh.com".to_owned(),
                cert_blob: overlong_blob,
                ca_public_key_sha512: ca_digest,
            },
        ] {
            let mech = SshAuthMechanism::UserCertificate(bad_uc);
            assert!(validate_auth_mechanism(&mech).is_err());
            assert!(matches!(
                verify_credential_binding(&mech, &cred, 150, 0, &[], &TestUserCaVerifier),
                Err(SshError::AuthFailed(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn rfc4252_publickey_signing_payload_encodes_exact_wire_format_and_rejects_prohibited()
    -> Result<(), Box<dyn std::error::Error>> {
        let raw_h = b"raw-negotiated-session-id-32byte".to_vec();
        let sid = SshSessionId::from_raw(raw_h.clone())?;

        // 1. Plain public-key payload matches RFC 4252 §7 field-for-field.
        let ed_blob = crate::host_identity::encode_ed25519_public_key_blob(&[0x5A; 32])?;
        let ed_sha512 = try_sha512(&ed_blob)?;
        let pk = SshAuthMechanism::PublicKey(SshPublicKeyAuth {
            username: "munio_svc".to_owned(),
            key_algorithm: "ssh-ed25519".to_owned(),
            public_key_blob: ed_blob.clone(),
            public_key_sha512: ed_sha512,
        });
        let pk_payload = build_rfc4252_publickey_signing_payload(&sid, &pk)?;
        let mut r = SshWireReader::new(&pk_payload);
        assert_eq!(r.read_bytes_bounded(256)?, raw_h.as_slice());
        assert_eq!(r.read_u8()?, SSH_MSG_USERAUTH_REQUEST);
        assert_eq!(r.read_utf8_bounded(64)?, "munio_svc");
        assert_eq!(r.read_utf8_bounded(64)?, "ssh-connection");
        assert_eq!(r.read_utf8_bounded(64)?, "publickey");
        assert!(r.read_bool()?);
        assert_eq!(r.read_utf8_bounded(64)?, "ssh-ed25519");
        assert_eq!(r.read_bytes_bounded(16_384)?, ed_blob.as_slice());
        assert_eq!(r.finish(), Ok(()));

        // 2. User-certificate payload embeds certificate algorithm and raw cert blob.
        let ca_key = crate::host_identity::encode_ed25519_public_key_blob(&[0x77; 32])?;
        let ca_digest = try_sha512(&ca_key)?;
        let placeholder_sig = encode_ssh_signature_blob("ssh-ed25519", b"placeholder")?;
        let mut nonce = Vec::with_capacity(32);
        let mut state: u64 = 0x5246_4334_3235_3237;
        while nonce.len() < 32 {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            nonce.extend_from_slice(&(z ^ (z >> 31)).to_le_bytes());
        }
        let cert_blob = resign_test_user_cert(&OpenSshCertificate::encode_ed25519_cert_v01(
            &nonce,
            &[0x33; 32],
            5,
            OPENSSH_CERT_TYPE_USER,
            "rfc4252-cert",
            &["munio_svc"],
            1_700_000_000,
            1_700_003_600,
            &[],
            &[],
            &ca_key,
            &placeholder_sig,
        )?)?;
        let uc = SshAuthMechanism::UserCertificate(SshUserCertificateAuth {
            username: "munio_svc".to_owned(),
            cert_algorithm: "ssh-ed25519-cert-v01@openssh.com".to_owned(),
            cert_blob: cert_blob.clone(),
            ca_public_key_sha512: ca_digest,
        });
        let uc_payload = build_rfc4252_publickey_signing_payload(&sid, &uc)?;
        let mut r2 = SshWireReader::new(&uc_payload);
        assert_eq!(r2.read_bytes_bounded(256)?, raw_h.as_slice());
        assert_eq!(r2.read_u8()?, SSH_MSG_USERAUTH_REQUEST);
        assert_eq!(r2.read_utf8_bounded(64)?, "munio_svc");
        assert_eq!(r2.read_utf8_bounded(64)?, "ssh-connection");
        assert_eq!(r2.read_utf8_bounded(64)?, "publickey");
        assert!(r2.read_bool()?);
        assert_eq!(
            r2.read_utf8_bounded(64)?,
            "ssh-ed25519-cert-v01@openssh.com"
        );
        assert_eq!(r2.read_bytes_bounded(16_384)?, cert_blob.as_slice());
        assert_eq!(r2.finish(), Ok(()));

        // 3. Prohibited methods and structurally malformed mechanisms fail closed.
        for bad in [
            SshAuthMechanism::Password,
            SshAuthMechanism::KeyboardInteractive,
            SshAuthMechanism::None,
        ] {
            assert!(matches!(
                build_rfc4252_publickey_signing_payload(&sid, &bad),
                Err(SshError::LegacyMechanismRefused(_))
            ));
        }
        let bad_pk = SshAuthMechanism::PublicKey(SshPublicKeyAuth {
            username: "bad user".to_owned(),
            key_algorithm: "ssh-ed25519".to_owned(),
            public_key_blob: ed_blob,
            public_key_sha512: ed_sha512,
        });
        assert!(build_rfc4252_publickey_signing_payload(&sid, &bad_pk).is_err());

        // 4. Malformed user certificate blobs surface `Validation` (never `HostCertificateInvalid`).
        let malformed_uc = SshAuthMechanism::UserCertificate(SshUserCertificateAuth {
            username: "munio_svc".to_owned(),
            cert_algorithm: "ssh-ed25519-cert-v01@openssh.com".to_owned(),
            cert_blob: b"truncated-or-corrupt-user-cert".to_vec(),
            ca_public_key_sha512: ca_digest,
        });
        assert!(matches!(
            validate_auth_mechanism(&malformed_uc),
            Err(SshError::Validation(_))
        ));
        assert!(matches!(
            validate_auth_mechanism_with_legacy(&malformed_uc, &[]),
            Err(SshError::Validation(_))
        ));
        assert!(matches!(
            build_rfc4252_publickey_signing_payload(&sid, &malformed_uc),
            Err(SshError::Validation(_))
        ));
        Ok(())
    }

    #[test]
    fn auth_token_redacts_debug_and_enforces_bounds() {
        assert_eq!(MAX_SSH_AUTH_TOKEN_BYTES, 16_384);
        assert!(SshAuthToken::new(Vec::new()).is_err());
        assert!(SshAuthToken::new(vec![0xAA; MAX_SSH_AUTH_TOKEN_BYTES + 1]).is_err());

        let tok = SshAuthToken::new(b"ephemeral-secret-token".to_vec());
        assert!(tok.is_ok());
        if let Ok(t) = tok {
            assert_eq!(t.as_bytes(), b"ephemeral-secret-token");
            assert_eq!(t.len(), 22);
            let dbg = format!("{t:?}");
            assert_eq!(dbg, "SshAuthToken([REDACTED])");
            assert!(!dbg.contains("ephemeral-secret"));
        }
    }
}

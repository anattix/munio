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
};
use crate::wire::SSH_HOST_KEY_BINDINGS;

/// Maximum byte length of a validated SSH login username (`64` ASCII bytes).
pub const MAX_SSH_USERNAME_LEN: usize = 64;

/// Maximum byte length of an ephemeral session-bound SSH authentication token/signature payload
/// (`16 KiB`).
pub const MAX_SSH_AUTH_TOKEN_BYTES: usize = 16 * 1024;

/// Maximum permitted validity duration for a short-lived OpenSSH user certificate (`1` hour).
pub const MAX_USER_CERT_LIFETIME_SECS: u64 = 3_600;

/// Admitted modern SSH user public-key algorithms.
pub const ADMITTED_SSH_USER_KEY_ALGORITHMS: [&str; 8] = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-512",
    "rsa-sha2-256",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

/// Admitted modern OpenSSH user certificate algorithms (`v01`).
pub const ADMITTED_SSH_USER_CERT_ALGORITHMS: [&str; 8] = [
    "ssh-ed25519-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    "rsa-sha2-512-cert-v01@openssh.com",
    "rsa-sha2-256-cert-v01@openssh.com",
    "sk-ssh-ed25519-cert-v01@openssh.com",
    "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
];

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshPublicKeyAuth {
    /// Target login username.
    pub username: String,
    /// SSH public-key algorithm (must be in [`ADMITTED_SSH_USER_KEY_ALGORITHMS`]).
    pub key_algorithm: String,
    /// SHA-512 digest of the client public key (must equal `BoundCredential::material_digest()`).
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
    /// Negotiated OpenSSH user certificate algorithm (must be in
    /// [`ADMITTED_SSH_USER_CERT_ALGORITHMS`]).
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
}

fn user_cert_wire_type_matches(negotiated_cert_alg: &str, wire_cert_alg: &str) -> bool {
    SSH_HOST_KEY_BINDINGS.iter().any(|b| {
        b.is_certificate
            && b.negotiated_algorithm == negotiated_cert_alg
            && b.wire_key_type == wire_cert_alg
    })
}

fn parse_and_validate_user_cert(
    uc: &SshUserCertificateAuth,
) -> Result<(OpenSshCertificate, Sha512Digest), SshError> {
    validate_username(&uc.username)?;
    if !ADMITTED_SSH_USER_CERT_ALGORITHMS.contains(&uc.cert_algorithm.as_str()) {
        return Err(SshError::Validation(
            "ssh user certificate algorithm is not in the admitted modern allowlist",
        ));
    }
    if uc.ca_public_key_sha512.as_bytes().iter().all(|&b| b == 0) {
        return Err(SshError::Validation(
            "ssh User CA digest must not be all-zero",
        ));
    }
    let cert = OpenSshCertificate::parse(&uc.cert_blob)?;
    if cert.cert_type != OPENSSH_CERT_TYPE_USER {
        return Err(SshError::Validation(
            "ssh user certificate must have SSH_CERT_TYPE_USER (1)",
        ));
    }
    if !user_cert_wire_type_matches(&uc.cert_algorithm, &cert.cert_algorithm) {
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
    Ok((cert, cert_sha512))
}

/// Validate `mechanism` and fail closed on password, keyboard-interactive, and `none` methods.
///
/// # Errors
///
/// Returns [`SshError::LegacyMechanismRefused`] for prohibited methods,
/// [`SshError::HostCertificateInvalid`] if a user certificate blob fails wire parsing, or
/// [`SshError::Validation`] if username, key/certificate algorithm, CA pin, principals, critical
/// options, or user-certificate lifetime bounds are invalid.
pub fn validate_auth_mechanism(mechanism: &SshAuthMechanism) -> Result<(), SshError> {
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
            validate_username(&pk.username)?;
            if !ADMITTED_SSH_USER_KEY_ALGORITHMS.contains(&pk.key_algorithm.as_str()) {
                return Err(SshError::Validation(
                    "ssh public-key algorithm is not in the admitted modern allowlist",
                ));
            }
            if pk.public_key_sha512.as_bytes().iter().all(|&b| b == 0) {
                return Err(SshError::Validation(
                    "ssh client public_key_sha512 must not be all-zero",
                ));
            }
            Ok(())
        }
        SshAuthMechanism::UserCertificate(uc) => {
            parse_and_validate_user_cert(uc)?;
            Ok(())
        }
    }
}

/// Verify that `mechanism` binds cleanly to `credential`, that `credential` is active within
/// `[now_unix - clock_uncertainty_secs, now_unix + clock_uncertainty_secs]`, and (for user
/// certificates) that the certificate passes full wire validation and is active under the same
/// conservative clock uncertainty.
///
/// # Errors
///
/// Returns [`SshError::LegacyMechanismRefused`] or [`SshError::AuthFailed`].
pub fn verify_credential_binding(
    mechanism: &SshAuthMechanism,
    credential: &BoundCredential,
    now_unix: u64,
    clock_uncertainty_secs: u64,
) -> Result<(), SshError> {
    match mechanism {
        SshAuthMechanism::Password
        | SshAuthMechanism::KeyboardInteractive
        | SshAuthMechanism::None => Err(SshError::LegacyMechanismRefused(
            "prohibited SSH authentication mechanism cannot bind credentials",
        )),
        SshAuthMechanism::PublicKey(pk) => {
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
            Ok(())
        }
        SshAuthMechanism::UserCertificate(uc) => {
            let (cert, cert_sha512) = parse_and_validate_user_cert(uc).map_err(|_| {
                SshError::AuthFailed("ssh user certificate failed structural policy validation")
            })?;
            if credential.material_digest() != cert_sha512 {
                return Err(SshError::AuthFailed(
                    "step-bound credential digest does not match configured SSH user certificate",
                ));
            }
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
            Ok(())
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
    /// Produce a session-bound [`SshAuthToken`] bound to `mechanism`, the live SSH exchange hash
    /// `session_id_sha512`, and the step-scoped `credential`.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::AuthFailed`] or [`SshError::LegacyMechanismRefused`].
    fn acquire_auth_token(
        &mut self,
        mechanism: &SshAuthMechanism,
        session_id_sha512: Sha512Digest,
        credential: &BoundCredential,
    ) -> Result<SshAuthToken, SshError>;
}

#[cfg(test)]
mod tests {
    use munio_contracts::ids::TenantId;

    use super::*;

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
            assert_eq!(mech.expected_material_digest(), None);
            assert_eq!(mech.username(), None);
            assert!(matches!(
                verify_credential_binding(&mech, &cred, 1_700_000_500, 0),
                Err(SshError::LegacyMechanismRefused(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn public_key_and_user_certificate_validation_and_binding()
    -> Result<(), Box<dyn std::error::Error>> {
        let pk = SshAuthMechanism::PublicKey(SshPublicKeyAuth {
            username: "munio_svc".to_owned(),
            key_algorithm: "ssh-ed25519".to_owned(),
            public_key_sha512: digest(0x44),
        });
        assert_eq!(validate_auth_mechanism(&pk), Ok(()));
        assert_eq!(pk.username(), Some("munio_svc"));
        assert_eq!(pk.expected_material_digest(), Some(digest(0x44)));
        let pk_cred = sample_credential(digest(0x44))?;
        assert_eq!(
            verify_credential_binding(&pk, &pk_cred, 1_700_000_500, 0),
            Ok(())
        );
        // PublicKey enforces BoundCredential validity window and clock uncertainty.
        assert_eq!(
            verify_credential_binding(&pk, &pk_cred, 1_700_000_000, 0),
            Ok(())
        );
        assert_eq!(
            verify_credential_binding(&pk, &pk_cred, 1_700_002_999, 0),
            Ok(())
        );
        assert!(matches!(
            verify_credential_binding(&pk, &pk_cred, 1_699_999_999, 0),
            Err(SshError::AuthFailed(_))
        ));
        assert!(matches!(
            verify_credential_binding(&pk, &pk_cred, 1_700_003_000, 0),
            Err(SshError::AuthFailed(_))
        ));
        assert_eq!(
            verify_credential_binding(&pk, &pk_cred, 1_700_000_030, 30),
            Ok(())
        );
        assert!(matches!(
            verify_credential_binding(&pk, &pk_cred, 1_700_000_029, 30),
            Err(SshError::AuthFailed(_))
        ));
        assert_eq!(
            verify_credential_binding(&pk, &pk_cred, 1_700_002_969, 30),
            Ok(())
        );
        assert!(matches!(
            verify_credential_binding(&pk, &pk_cred, 1_700_002_970, 30),
            Err(SshError::AuthFailed(_))
        ));
        assert!(matches!(
            verify_credential_binding(&pk, &pk_cred, 5, 10),
            Err(SshError::AuthFailed(_))
        ));
        assert!(matches!(
            verify_credential_binding(&pk, &pk_cred, u64::MAX, 1),
            Err(SshError::AuthFailed(_))
        ));
        assert!(matches!(
            verify_credential_binding(&pk, &sample_credential(digest(0x99))?, 1_700_000_500, 0),
            Err(SshError::AuthFailed(_))
        ));

        // Weak ssh-rsa SHA-1 rejected.
        let bad_pk_alg = SshAuthMechanism::PublicKey(SshPublicKeyAuth {
            username: "munio_svc".to_owned(),
            key_algorithm: "ssh-rsa".to_owned(),
            public_key_sha512: digest(0x44),
        });
        assert!(validate_auth_mechanism(&bad_pk_alg).is_err());

        // Zero digest rejected.
        let bad_pk_zero = SshAuthMechanism::PublicKey(SshPublicKeyAuth {
            username: "munio_svc".to_owned(),
            key_algorithm: "ssh-ed25519".to_owned(),
            public_key_sha512: Sha512Digest::from_bytes([0u8; 64]),
        });
        assert!(validate_auth_mechanism(&bad_pk_zero).is_err());

        // Valid short-lived user certificate built as a real OpenSSH v01 wire blob.
        let ca_key = b"ssh-ed25519-user-ca-key";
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
            OpenSshCertificate::encode_ed25519_cert_v01(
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
                b"user-ca-sig",
            )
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
        assert_eq!(
            verify_credential_binding(&uc, &cred_long, 1_700_000_000, 0),
            Ok(())
        );
        assert_eq!(
            verify_credential_binding(
                &uc,
                &cred_long,
                1_700_000_000 + MAX_USER_CERT_LIFETIME_SECS - 1,
                0,
            ),
            Ok(())
        );
        // Conservative clock uncertainty tightens both sides of user cert and credential window.
        assert_eq!(
            verify_credential_binding(&uc, &cred_long, 1_700_000_030, 30),
            Ok(())
        );
        assert!(matches!(
            verify_credential_binding(&uc, &cred_long, 1_700_000_029, 30),
            Err(SshError::AuthFailed(_))
        ));
        assert_eq!(
            verify_credential_binding(
                &uc,
                &cred_long,
                1_700_000_000 + MAX_USER_CERT_LIFETIME_SECS - 31,
                30,
            ),
            Ok(())
        );
        assert!(matches!(
            verify_credential_binding(
                &uc,
                &cred_long,
                1_700_000_000 + MAX_USER_CERT_LIFETIME_SECS - 30,
                30,
            ),
            Err(SshError::AuthFailed(_))
        ));
        assert!(matches!(
            verify_credential_binding(&uc, &cred_long, 1_699_999_999, 0),
            Err(SshError::AuthFailed(_))
        ));
        assert!(matches!(
            verify_credential_binding(
                &uc,
                &cred_long,
                1_700_000_000 + MAX_USER_CERT_LIFETIME_SECS,
                0,
            ),
            Err(SshError::AuthFailed(_))
        ));
        // User certificate outliving BoundCredential (`cred` expires at +3000, cert at +3600)
        // must be rejected once BoundCredential expires.
        assert_eq!(
            verify_credential_binding(&uc, &cred, 1_700_002_999, 0),
            Ok(())
        );
        assert!(matches!(
            verify_credential_binding(&uc, &cred, 1_700_003_000, 0),
            Err(SshError::AuthFailed(_))
        ));
        assert!(matches!(
            verify_credential_binding(&uc, &sample_credential(digest(0xEE))?, 1_700_000_500, 0),
            Err(SshError::AuthFailed(_))
        ));

        // Verify user-key & user-cert tables align with SSH_HOST_KEY_BINDINGS.
        for alg in ADMITTED_SSH_USER_KEY_ALGORITHMS {
            assert!(
                SSH_HOST_KEY_BINDINGS
                    .iter()
                    .any(|b| !b.is_certificate && b.negotiated_algorithm == alg)
            );
        }
        for alg in ADMITTED_SSH_USER_CERT_ALGORITHMS {
            assert!(
                SSH_HOST_KEY_BINDINGS
                    .iter()
                    .any(|b| b.is_certificate && b.negotiated_algorithm == alg)
            );
        }

        // RSA SHA-2 user certificate negotiated algorithm maps to wire `ssh-rsa-cert-v01@openssh.com`.
        assert!(user_cert_wire_type_matches(
            "rsa-sha2-512-cert-v01@openssh.com",
            "ssh-rsa-cert-v01@openssh.com"
        ));
        assert!(user_cert_wire_type_matches(
            "rsa-sha2-256-cert-v01@openssh.com",
            "ssh-rsa-cert-v01@openssh.com"
        ));
        assert!(!user_cert_wire_type_matches(
            "rsa-sha2-512-cert-v01@openssh.com",
            "ssh-ed25519-cert-v01@openssh.com"
        ));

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
            b"other-ca",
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
                verify_credential_binding(&mech, &cred, 150, 0),
                Err(SshError::AuthFailed(_))
            ));
        }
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

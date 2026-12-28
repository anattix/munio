//! SSH client authentication policy, username validation, zeroized ephemeral token custody, and
//! unconditional refusal of password, keyboard-interactive, and `none` authentication.

use std::fmt;

use munio_contracts::digest::Sha512Digest;
use munio_custody::secret::SecretVec;
use munio_execution::BoundCredential;

use crate::error::SshError;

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshUserCertificateAuth {
    /// Target login username (must be authorized as a principal in the user certificate).
    pub username: String,
    /// OpenSSH user certificate algorithm (must be in [`ADMITTED_SSH_USER_CERT_ALGORITHMS`]).
    pub cert_algorithm: String,
    /// SHA-512 digest of the bound user certificate blob (must equal
    /// `BoundCredential::material_digest()`).
    pub cert_sha512: Sha512Digest,
    /// SHA-512 digest of the pinned issuing User CA public key.
    pub ca_public_key_sha512: Sha512Digest,
    /// Certificate validity start (`valid_after`, Unix seconds).
    pub valid_after_unix: u64,
    /// Certificate validity end (`valid_before`, Unix seconds; max 1-hour lifetime).
    pub valid_before_unix: u64,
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
    /// `None` for prohibited mechanisms.
    #[must_use]
    pub const fn expected_material_digest(&self) -> Option<Sha512Digest> {
        match self {
            Self::PublicKey(pk) => Some(pk.public_key_sha512),
            Self::UserCertificate(uc) => Some(uc.cert_sha512),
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

/// Validate `mechanism` and fail closed on password, keyboard-interactive, and `none` methods.
///
/// # Errors
///
/// Returns [`SshError::LegacyMechanismRefused`] for prohibited methods or [`SshError::Validation`]
/// if username, key/certificate algorithm, digests, or user-certificate lifetime bounds are
/// invalid.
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
            validate_username(&uc.username)?;
            if !ADMITTED_SSH_USER_CERT_ALGORITHMS.contains(&uc.cert_algorithm.as_str()) {
                return Err(SshError::Validation(
                    "ssh user certificate algorithm is not in the admitted modern allowlist",
                ));
            }
            if uc.cert_sha512.as_bytes().iter().all(|&b| b == 0)
                || uc.ca_public_key_sha512.as_bytes().iter().all(|&b| b == 0)
            {
                return Err(SshError::Validation(
                    "ssh user certificate and User CA digests must not be all-zero",
                ));
            }
            if uc.valid_before_unix <= uc.valid_after_unix {
                return Err(SshError::Validation(
                    "ssh user certificate validity window must satisfy valid_before > valid_after",
                ));
            }
            if uc.valid_before_unix.saturating_sub(uc.valid_after_unix)
                > MAX_USER_CERT_LIFETIME_SECS
            {
                return Err(SshError::Validation(
                    "ssh user certificate validity exceeds 1-hour maximum lifetime",
                ));
            }
            Ok(())
        }
    }
}

/// Verify that `mechanism` binds cleanly to `credential` and (for user certificates) is active at
/// `now_unix`.
///
/// # Errors
///
/// Returns [`SshError::LegacyMechanismRefused`] or [`SshError::AuthFailed`].
pub fn verify_credential_binding(
    mechanism: &SshAuthMechanism,
    credential: &BoundCredential,
    now_unix: u64,
) -> Result<(), SshError> {
    let Some(expected) = mechanism.expected_material_digest() else {
        return Err(SshError::LegacyMechanismRefused(
            "prohibited SSH authentication mechanism cannot bind credentials",
        ));
    };
    if credential.material_digest() != expected {
        return Err(SshError::AuthFailed(
            "step-bound credential digest does not match configured SSH key or certificate",
        ));
    }
    if let SshAuthMechanism::UserCertificate(uc) = mechanism
        && (now_unix < uc.valid_after_unix || now_unix >= uc.valid_before_unix)
    {
        return Err(SshError::AuthFailed(
            "ssh user certificate is expired or not yet active",
        ));
    }
    Ok(())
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
        if bytes.is_empty() || bytes.len() > MAX_SSH_AUTH_TOKEN_BYTES {
            return Err(SshError::AuthFailed(
                "ssh authentication token must be 1..=16384 bytes",
            ));
        }
        Ok(Self {
            bytes: SecretVec::new(bytes),
        })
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
                verify_credential_binding(&mech, &cred, 1_700_000_500),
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
        assert_eq!(
            verify_credential_binding(&pk, &sample_credential(digest(0x44))?, 1_700_000_500),
            Ok(())
        );
        assert!(matches!(
            verify_credential_binding(&pk, &sample_credential(digest(0x99))?, 1_700_000_500),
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

        // Valid short-lived user certificate.
        let uc = SshAuthMechanism::UserCertificate(SshUserCertificateAuth {
            username: "munio_svc".to_owned(),
            cert_algorithm: "ssh-ed25519-cert-v01@openssh.com".to_owned(),
            cert_sha512: digest(0x55),
            ca_public_key_sha512: digest(0x66),
            valid_after_unix: 1_700_000_000,
            valid_before_unix: 1_700_000_000 + MAX_USER_CERT_LIFETIME_SECS,
        });
        assert_eq!(validate_auth_mechanism(&uc), Ok(()));
        assert_eq!(uc.username(), Some("munio_svc"));
        assert_eq!(uc.expected_material_digest(), Some(digest(0x55)));
        let cred = sample_credential(digest(0x55))?;
        assert_eq!(verify_credential_binding(&uc, &cred, 1_700_000_000), Ok(()));
        assert_eq!(
            verify_credential_binding(&uc, &cred, 1_700_000_000 + MAX_USER_CERT_LIFETIME_SECS - 1),
            Ok(())
        );
        assert!(matches!(
            verify_credential_binding(&uc, &cred, 1_699_999_999),
            Err(SshError::AuthFailed(_))
        ));
        assert!(matches!(
            verify_credential_binding(&uc, &cred, 1_700_000_000 + MAX_USER_CERT_LIFETIME_SECS),
            Err(SshError::AuthFailed(_))
        ));

        // Overlong lifetime, inverted window, bad alg, zero digests rejected.
        for bad_uc in [
            SshUserCertificateAuth {
                username: "munio_svc".to_owned(),
                cert_algorithm: "ssh-rsa-cert-v01@openssh.com".to_owned(),
                cert_sha512: digest(0x55),
                ca_public_key_sha512: digest(0x66),
                valid_after_unix: 100,
                valid_before_unix: 200,
            },
            SshUserCertificateAuth {
                username: "munio_svc".to_owned(),
                cert_algorithm: "ssh-ed25519-cert-v01@openssh.com".to_owned(),
                cert_sha512: Sha512Digest::from_bytes([0u8; 64]),
                ca_public_key_sha512: digest(0x66),
                valid_after_unix: 100,
                valid_before_unix: 200,
            },
            SshUserCertificateAuth {
                username: "munio_svc".to_owned(),
                cert_algorithm: "ssh-ed25519-cert-v01@openssh.com".to_owned(),
                cert_sha512: digest(0x55),
                ca_public_key_sha512: Sha512Digest::from_bytes([0u8; 64]),
                valid_after_unix: 100,
                valid_before_unix: 200,
            },
            SshUserCertificateAuth {
                username: "munio_svc".to_owned(),
                cert_algorithm: "ssh-ed25519-cert-v01@openssh.com".to_owned(),
                cert_sha512: digest(0x55),
                ca_public_key_sha512: digest(0x66),
                valid_after_unix: 200,
                valid_before_unix: 200,
            },
            SshUserCertificateAuth {
                username: "munio_svc".to_owned(),
                cert_algorithm: "ssh-ed25519-cert-v01@openssh.com".to_owned(),
                cert_sha512: digest(0x55),
                ca_public_key_sha512: digest(0x66),
                valid_after_unix: 100,
                valid_before_unix: 100 + MAX_USER_CERT_LIFETIME_SECS + 1,
            },
        ] {
            assert!(validate_auth_mechanism(&SshAuthMechanism::UserCertificate(bad_uc)).is_err());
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

//! Closed 19-role cryptographic boundary matrix and public verifier trait.
//!
//! Public cryptographic operations (digests, TLS/QUIC/SSH transport bindings, and signature
//! verification) belong exclusively to `munio-crypto`. Secret-bearing operations (application KEM
//! encapsulation/decapsulation, AEAD, HKDF/HMAC key schedules, signing, RNG, and stateful LMS)
//! belong exclusively to `munio-custody`. The two role sets are strictly disjoint.

use core::fmt;

/// Closed register of all nineteen Munio cryptographic roles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CryptoRole {
    /// Cryptographic digest primitives (`SHA-256`, `SHA-384`, `SHA-512`, `SHA3-512`).
    Digest,
    /// TLS transport provider binding.
    TlsProvider,
    /// QUIC transport provider binding.
    QuicProvider,
    /// SSH key-exchange backend.
    SshKexBackend,
    /// SSH ML-KEM key-exchange adapter.
    SshKexMlKem,
    /// Public Ed25519 signature verification.
    SigVerifyEd25519,
    /// Public ML-DSA signature verification.
    SigVerifyMlDsa,
    /// Public SLH-DSA signature verification.
    SigVerifySlhDsa,
    /// Application-envelope X25519 DH-KEM custody operation.
    AppKemX25519,
    /// Application-envelope ML-KEM custody operation.
    AppKemMlKem,
    /// Application-envelope HQC-3 custody operation.
    AppKemHqc,
    /// Application-envelope AES-256-GCM AEAD custody operation.
    AppAead,
    /// Application-envelope HKDF key-schedule custody operation.
    AppKdfHkdf,
    /// Application-envelope HMAC confirmation custody operation.
    AppMacHmac,
    /// Ed25519 signing custody operation.
    SigSignEd25519,
    /// ML-DSA signing custody operation.
    SigSignMlDsa,
    /// SLH-DSA signing custody operation.
    SigSignSlhDsa,
    /// Cryptographic random number generation custody operation.
    Rng,
    /// Stateful LMS release-signing custody operation.
    LmsSign,
}

/// Owning crate boundary for a [`CryptoRole`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RoleOwner {
    /// Public verification, digest, and transport-binding crate (`munio-crypto`).
    MunioCrypto,
    /// Secret-bearing custody crate (`munio-custody`).
    MunioCustody,
}

impl RoleOwner {
    /// Canonical crate name owning the role.
    #[must_use]
    pub const fn crate_name(self) -> &'static str {
        match self {
            Self::MunioCrypto => "munio-crypto",
            Self::MunioCustody => "munio-custody",
        }
    }
}

impl fmt::Display for RoleOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.crate_name())
    }
}

impl CryptoRole {
    /// All nineteen registered cryptographic roles in canonical order.
    pub const ALL: [Self; 19] = [
        Self::Digest,
        Self::TlsProvider,
        Self::QuicProvider,
        Self::SshKexBackend,
        Self::SshKexMlKem,
        Self::SigVerifyEd25519,
        Self::SigVerifyMlDsa,
        Self::SigVerifySlhDsa,
        Self::AppKemX25519,
        Self::AppKemMlKem,
        Self::AppKemHqc,
        Self::AppAead,
        Self::AppKdfHkdf,
        Self::AppMacHmac,
        Self::SigSignEd25519,
        Self::SigSignMlDsa,
        Self::SigSignSlhDsa,
        Self::Rng,
        Self::LmsSign,
    ];

    /// Canonical kebab-case identifier for this role.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Digest => "digest",
            Self::TlsProvider => "tls-provider",
            Self::QuicProvider => "quic-provider",
            Self::SshKexBackend => "ssh-kex-backend",
            Self::SshKexMlKem => "ssh-kex-mlkem",
            Self::SigVerifyEd25519 => "sig-verify-ed25519",
            Self::SigVerifyMlDsa => "sig-verify-mldsa",
            Self::SigVerifySlhDsa => "sig-verify-slhdsa",
            Self::AppKemX25519 => "app-kem-x25519",
            Self::AppKemMlKem => "app-kem-mlkem",
            Self::AppKemHqc => "app-kem-hqc",
            Self::AppAead => "app-aead",
            Self::AppKdfHkdf => "app-kdf-hkdf",
            Self::AppMacHmac => "app-mac-hmac",
            Self::SigSignEd25519 => "sig-sign-ed25519",
            Self::SigSignMlDsa => "sig-sign-mldsa",
            Self::SigSignSlhDsa => "sig-sign-slhdsa",
            Self::Rng => "rng",
            Self::LmsSign => "lms-sign",
        }
    }

    /// Parse a canonical role identifier.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "digest" => Some(Self::Digest),
            "tls-provider" => Some(Self::TlsProvider),
            "quic-provider" => Some(Self::QuicProvider),
            "ssh-kex-backend" => Some(Self::SshKexBackend),
            "ssh-kex-mlkem" => Some(Self::SshKexMlKem),
            "sig-verify-ed25519" => Some(Self::SigVerifyEd25519),
            "sig-verify-mldsa" => Some(Self::SigVerifyMlDsa),
            "sig-verify-slhdsa" => Some(Self::SigVerifySlhDsa),
            "app-kem-x25519" => Some(Self::AppKemX25519),
            "app-kem-mlkem" => Some(Self::AppKemMlKem),
            "app-kem-hqc" => Some(Self::AppKemHqc),
            "app-aead" => Some(Self::AppAead),
            "app-kdf-hkdf" => Some(Self::AppKdfHkdf),
            "app-mac-hmac" => Some(Self::AppMacHmac),
            "sig-sign-ed25519" => Some(Self::SigSignEd25519),
            "sig-sign-mldsa" => Some(Self::SigSignMlDsa),
            "sig-sign-slhdsa" => Some(Self::SigSignSlhDsa),
            "rng" => Some(Self::Rng),
            "lms-sign" => Some(Self::LmsSign),
            _ => None,
        }
    }

    /// Owning crate boundary for this role.
    #[must_use]
    pub const fn owner(self) -> RoleOwner {
        match self {
            Self::Digest
            | Self::TlsProvider
            | Self::QuicProvider
            | Self::SshKexBackend
            | Self::SshKexMlKem
            | Self::SigVerifyEd25519
            | Self::SigVerifyMlDsa
            | Self::SigVerifySlhDsa => RoleOwner::MunioCrypto,
            Self::AppKemX25519
            | Self::AppKemMlKem
            | Self::AppKemHqc
            | Self::AppAead
            | Self::AppKdfHkdf
            | Self::AppMacHmac
            | Self::SigSignEd25519
            | Self::SigSignMlDsa
            | Self::SigSignSlhDsa
            | Self::Rng
            | Self::LmsSign => RoleOwner::MunioCustody,
        }
    }

    /// Returns `true` iff this role handles secret cryptographic key material.
    #[must_use]
    pub const fn is_custody_role(self) -> bool {
        matches!(self.owner(), RoleOwner::MunioCustody)
    }
}

impl fmt::Display for CryptoRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Artifact deployment profile determining which cryptographic roles may be compiled into a binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ArtifactCryptoProfile {
    /// Default operator/agent build profile (`default`).
    Default,
    /// Server strict FIPS/validated boundary profile (`server-strict`).
    ServerStrict,
    /// Approver strict hardware-custody boundary profile (`approver-strict`).
    ApproverStrict,
    /// Server per-role hybrid provider profile (`server-per-role`).
    ServerPerRole,
    /// Approver per-role hybrid provider profile (`approver-per-role`).
    ApproverPerRole,
    /// Zero-custody ciphertext relay profile (`relay`).
    Relay,
    /// OpenTofu provider bridge profile (`tofu`).
    Tofu,
    /// Browser WebAssembly verification-only profile (`wasm`).
    Wasm,
}

const ROLES_ALL_EXCEPT_LMS: &[CryptoRole] = &[
    CryptoRole::Digest,
    CryptoRole::TlsProvider,
    CryptoRole::QuicProvider,
    CryptoRole::SshKexBackend,
    CryptoRole::SshKexMlKem,
    CryptoRole::SigVerifyEd25519,
    CryptoRole::SigVerifyMlDsa,
    CryptoRole::SigVerifySlhDsa,
    CryptoRole::AppKemX25519,
    CryptoRole::AppKemMlKem,
    CryptoRole::AppKemHqc,
    CryptoRole::AppAead,
    CryptoRole::AppKdfHkdf,
    CryptoRole::AppMacHmac,
    CryptoRole::SigSignEd25519,
    CryptoRole::SigSignMlDsa,
    CryptoRole::SigSignSlhDsa,
    CryptoRole::Rng,
];

const ROLES_SERVER_FULL: &[CryptoRole] = &CryptoRole::ALL;

const ROLES_APPROVER: &[CryptoRole] = &[
    CryptoRole::Digest,
    CryptoRole::TlsProvider,
    CryptoRole::SigVerifyEd25519,
    CryptoRole::SigVerifyMlDsa,
    CryptoRole::SigVerifySlhDsa,
    CryptoRole::AppKemX25519,
    CryptoRole::AppKemMlKem,
    CryptoRole::AppKemHqc,
    CryptoRole::AppAead,
    CryptoRole::AppKdfHkdf,
    CryptoRole::AppMacHmac,
    CryptoRole::SigSignEd25519,
    CryptoRole::SigSignMlDsa,
    CryptoRole::SigSignSlhDsa,
    CryptoRole::Rng,
    CryptoRole::LmsSign,
];

const ROLES_RELAY: &[CryptoRole] = &[
    CryptoRole::Digest,
    CryptoRole::TlsProvider,
    CryptoRole::QuicProvider,
    CryptoRole::SigVerifyEd25519,
    CryptoRole::SigVerifyMlDsa,
    CryptoRole::SigVerifySlhDsa,
];

const ROLES_TOFU: &[CryptoRole] = &[
    CryptoRole::Digest,
    CryptoRole::TlsProvider,
    CryptoRole::SigVerifyEd25519,
    CryptoRole::SigVerifyMlDsa,
    CryptoRole::SigVerifySlhDsa,
];

const ROLES_WASM: &[CryptoRole] = &[
    CryptoRole::Digest,
    CryptoRole::SigVerifyEd25519,
    CryptoRole::SigVerifyMlDsa,
    CryptoRole::SigVerifySlhDsa,
];

impl ArtifactCryptoProfile {
    /// All eight registered artifact profiles in canonical order.
    pub const ALL: [Self; 8] = [
        Self::Default,
        Self::ServerStrict,
        Self::ApproverStrict,
        Self::ServerPerRole,
        Self::ApproverPerRole,
        Self::Relay,
        Self::Tofu,
        Self::Wasm,
    ];

    /// Canonical wire string for this artifact profile.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::ServerStrict => "server-strict",
            Self::ApproverStrict => "approver-strict",
            Self::ServerPerRole => "server-per-role",
            Self::ApproverPerRole => "approver-per-role",
            Self::Relay => "relay",
            Self::Tofu => "tofu",
            Self::Wasm => "wasm",
        }
    }

    /// Parse a canonical artifact profile name.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "default" => Some(Self::Default),
            "server-strict" => Some(Self::ServerStrict),
            "approver-strict" => Some(Self::ApproverStrict),
            "server-per-role" => Some(Self::ServerPerRole),
            "approver-per-role" => Some(Self::ApproverPerRole),
            "relay" => Some(Self::Relay),
            "tofu" => Some(Self::Tofu),
            "wasm" => Some(Self::Wasm),
            _ => None,
        }
    }

    /// Closed set of cryptographic roles admitted for this artifact profile.
    #[must_use]
    pub const fn admitted_roles(self) -> &'static [CryptoRole] {
        match self {
            Self::Default => ROLES_ALL_EXCEPT_LMS,
            Self::ServerStrict | Self::ServerPerRole => ROLES_SERVER_FULL,
            Self::ApproverStrict | Self::ApproverPerRole => ROLES_APPROVER,
            Self::Relay => ROLES_RELAY,
            Self::Tofu => ROLES_TOFU,
            Self::Wasm => ROLES_WASM,
        }
    }

    /// Returns `true` iff this artifact profile admits any secret-bearing custody role.
    #[must_use]
    pub fn permits_custody(self) -> bool {
        self.admitted_roles()
            .iter()
            .any(|role| role.is_custody_role())
    }
}

impl fmt::Display for ArtifactCryptoProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Public cryptographic signature-verification provider trait implemented by concrete backends
/// or deterministic test verifiers.
pub trait SignatureVerifier {
    /// Verify a single component signature against `public_key`, `message` (the domain-framed
    /// preimage), and optional `context` (`None` for Ed25519; `Some("munio/01/<domain>")` for
    /// ML-DSA and SLH-DSA).
    ///
    /// Returns `true` if and only if the signature is valid under `algorithm`.
    #[must_use]
    fn verify_component(
        &self,
        algorithm: &str,
        public_key: &[u8],
        message: &[u8],
        context: Option<&[u8]>,
        signature: &[u8],
    ) -> bool;
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    #[test]
    fn nineteen_roles_partition_cleanly_between_crypto_and_custody() {
        assert_eq!(CryptoRole::ALL.len(), 19);
        let mut public_count = 0usize;
        let mut custody_count = 0usize;
        for (i, &role) in CryptoRole::ALL.iter().enumerate() {
            assert_eq!(CryptoRole::parse(role.as_str()), Some(role));
            assert_eq!(format!("{role}"), role.as_str());
            for &other in &CryptoRole::ALL[i + 1..] {
                assert_ne!(role.as_str(), other.as_str());
            }
            match role.owner() {
                RoleOwner::MunioCrypto => {
                    assert!(!role.is_custody_role());
                    assert_eq!(role.owner().crate_name(), "munio-crypto");
                    assert_eq!(format!("{}", role.owner()), "munio-crypto");
                    public_count += 1;
                }
                RoleOwner::MunioCustody => {
                    assert!(role.is_custody_role());
                    assert_eq!(role.owner().crate_name(), "munio-custody");
                    assert_eq!(format!("{}", role.owner()), "munio-custody");
                    custody_count += 1;
                }
            }
        }
        assert_eq!(public_count, 8);
        assert_eq!(custody_count, 11);
        assert_eq!(CryptoRole::parse("unknown"), None);
    }

    #[test]
    fn artifact_profiles_enforce_zero_custody_on_relay_tofu_and_wasm() {
        assert_eq!(ArtifactCryptoProfile::ALL.len(), 8);
        for profile in ArtifactCryptoProfile::ALL {
            assert_eq!(
                ArtifactCryptoProfile::parse(profile.as_str()),
                Some(profile)
            );
            assert_eq!(format!("{profile}"), profile.as_str());
            assert!(!profile.admitted_roles().is_empty());
        }
        assert_eq!(ArtifactCryptoProfile::parse("unknown"), None);

        assert!(!ArtifactCryptoProfile::Relay.permits_custody());
        assert!(!ArtifactCryptoProfile::Tofu.permits_custody());
        assert!(!ArtifactCryptoProfile::Wasm.permits_custody());

        assert!(ArtifactCryptoProfile::Default.permits_custody());
        assert!(ArtifactCryptoProfile::ServerStrict.permits_custody());
        assert!(ArtifactCryptoProfile::ApproverStrict.permits_custody());
        assert!(ArtifactCryptoProfile::ServerPerRole.permits_custody());
        assert!(ArtifactCryptoProfile::ApproverPerRole.permits_custody());

        // Default excludes stateful LMS; server and approver profiles admit it explicitly.
        assert!(
            !ArtifactCryptoProfile::Default
                .admitted_roles()
                .contains(&CryptoRole::LmsSign)
        );
        assert!(
            ArtifactCryptoProfile::ServerStrict
                .admitted_roles()
                .contains(&CryptoRole::LmsSign)
        );
        assert!(
            ArtifactCryptoProfile::ApproverStrict
                .admitted_roles()
                .contains(&CryptoRole::LmsSign)
        );
    }
}

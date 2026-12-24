//! Closed cryptographic profile, suite, domain, assurance-label, and stop-gate policy registry.
//!
//! Munio admits exactly two cryptographic profiles (`hybrid-defense-in-depth` and `cnsa-2.0`) and
//! ten closed suite identifiers across TLS, application envelopes, signatures, and release
//! signatures. Every profile/suite/domain/assurance-label combination is evaluated fail-closed:
//! unknown identifiers, cross-profile mixing, missing profile selections, unapproved reduced
//! suites, and protected-class downgrades are rejected with typed policy errors mapping to
//! [`MunioExitCode::CryptoProfileUnavailable`].

use core::fmt;

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::MunioExitCode;
use munio_contracts::protection::{MNE3_SUITE_ID, PayloadClass};

/// Maximum UTF-8 byte length permitted by FIPS 204 / FIPS 205 signature context strings.
pub const MAX_SIGNATURE_CONTEXT_BYTES: usize = 255;

/// Warning identifier emitted when `cnsa-2.0` is used in long-lived governance signature domains.
pub const REDUCED_FAMILY_DIVERSITY_WARNING: &str = "reduced-family-diversity";

/// Canonical machine error code for unavailable or policy-refused cryptographic profiles/suites.
pub const CRYPTO_PROFILE_UNAVAILABLE_CODE: &str = "crypto_profile_unavailable";

/// Closed set of cryptographic profiles admitted by Munio.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CryptoProfile {
    /// Default multi-family hybrid post-quantum profile (`hybrid-defense-in-depth`).
    HybridDefenseInDepth,
    /// Opt-in CNSA 2.0 application profile (`cnsa-2.0`).
    Cnsa2_0,
}

impl CryptoProfile {
    /// All registered cryptographic profiles in canonical order.
    pub const ALL: [Self; 2] = [Self::HybridDefenseInDepth, Self::Cnsa2_0];

    /// Canonical wire string for this profile.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HybridDefenseInDepth => "hybrid-defense-in-depth",
            Self::Cnsa2_0 => "cnsa-2.0",
        }
    }

    /// Parse a canonical wire profile identifier.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "hybrid-defense-in-depth" => Some(Self::HybridDefenseInDepth),
            "cnsa-2.0" => Some(Self::Cnsa2_0),
            _ => None,
        }
    }
}

impl fmt::Display for CryptoProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Functional category of a registered cryptographic suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SuiteCategory {
    /// Transport Layer Security handshake suite.
    Tls,
    /// Application-layer encrypted envelope suite.
    Envelope,
    /// Composite or single-family co-signature suite.
    Signature,
    /// Stateful hash-based release signature suite.
    ReleaseSignature,
}

impl SuiteCategory {
    /// All suite categories in canonical order.
    pub const ALL: [Self; 4] = [
        Self::Tls,
        Self::Envelope,
        Self::Signature,
        Self::ReleaseSignature,
    ];

    /// Canonical wire string for this suite category.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Envelope => "envelope",
            Self::Signature => "signature",
            Self::ReleaseSignature => "release-signature",
        }
    }

    /// Parse a canonical wire suite category string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "tls" => Some(Self::Tls),
            "envelope" => Some(Self::Envelope),
            "signature" => Some(Self::Signature),
            "release-signature" => Some(Self::ReleaseSignature),
            _ => None,
        }
    }
}

impl fmt::Display for SuiteCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Normative production stop-gate limitation blocking a suite until provider qualification passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StopGateLimitation {
    /// Triple-family HQC-3 protected-class envelope suite awaits final standard/provider admission.
    ProtectedClassHqc,
    /// CNSA 2.0 TLS draft suite awaits ratified standard and provider qualification.
    Cnsa2TlsDraft,
    /// CNSA 2.0 stateful LMS release-signature suite awaits stateful custody admission.
    Cnsa2ReleaseLms,
}

impl StopGateLimitation {
    /// Normative limitation code surfaced in operator diagnostics and CLI output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProtectedClassHqc => "LIM-PROTECTED-CLASS-HQC",
            Self::Cnsa2TlsDraft => "LIM-CNSA2-TLS-DRAFT",
            Self::Cnsa2ReleaseLms => "LIM-CNSA2-RELEASE-LMS",
        }
    }

    /// Canonical machine error code for all stop-gate refusals.
    #[must_use]
    pub const fn error_code(self) -> &'static str {
        let _ = self;
        CRYPTO_PROFILE_UNAVAILABLE_CODE
    }

    /// Canonical CLI exit code for all stop-gate refusals (`8`).
    #[must_use]
    pub const fn exit_code(self) -> MunioExitCode {
        let _ = self;
        MunioExitCode::CryptoProfileUnavailable
    }
}

impl fmt::Display for StopGateLimitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Production availability status of a registered suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SuiteAvailability {
    /// Suite is available for production use under its policy rules.
    Available,
    /// Suite is fail-closed in production under a recorded stop-gate limitation.
    Unavailable(StopGateLimitation),
}

impl SuiteAvailability {
    /// Returns `true` iff this suite is available in production.
    #[must_use]
    pub const fn is_available(self) -> bool {
        matches!(self, Self::Available)
    }

    /// Return the blocking limitation when unavailable.
    #[must_use]
    pub const fn limitation(self) -> Option<StopGateLimitation> {
        match self {
            Self::Available => None,
            Self::Unavailable(lim) => Some(lim),
        }
    }
}

/// Closed register of all ten Munio cryptographic suite identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SuiteId {
    /// Hybrid TLS key exchange (`X25519MLKEM768`, `tls-x25519-mlkem768-r10024`).
    TlsX25519MlKem768,
    /// Three-family hybrid application envelope (`mne3-x25519-mlkem768-hqc3-r20261012-01`).
    Mne3X25519MlKem768Hqc3,
    /// Two-family exception application envelope (`mne2-x25519-mlkem768-01`).
    Mne2X25519MlKem768,
    /// Three-family hybrid co-signature (`mns3-ed25519-mldsa65-slh192s-01`).
    Mns3Ed25519MlDsa65Slh192s,
    /// Two-family exception co-signature (`mns2-ed25519-mldsa65-01`).
    Mns2Ed25519MlDsa65,
    /// CNSA 2.0 TLS draft profile (`cnsa2-tls-draft06`).
    Cnsa2TlsDraft06,
    /// CNSA 2.0 ML-KEM-1024 + AES-256-GCM application envelope (`cnsa2-mlkem1024-aes256gcm-01`).
    Cnsa2MlKem1024Aes256Gcm,
    /// CNSA 2.0 ML-DSA-87 signature suite (`cnsa2-mldsa87-01`).
    Cnsa2MlDsa87,
    /// CNSA 2.0 ML-DSA-87 + SLH-DSA-SHA2-256s hash-hedged signature suite (`cnsa2-mldsa87-slh256s-01`).
    Cnsa2MlDsa87Slh256s,
    /// CNSA 2.0 stateful LMS release signature suite (`cnsa2-release-lms-sha256-m32-h20-w8-01`).
    Cnsa2ReleaseLmsSha256M32H20W8,
}

const COMP_TLS_HYBRID: &[&str] = &["x25519", "ml-kem-768"];
const COMP_MNE3: &[&str] = &["x25519", "ml-kem-768", "hqc-3-r20261012"];
const COMP_MNE2: &[&str] = &["x25519", "ml-kem-768"];
const COMP_MNS3: &[&str] = &["ed25519", "ml-dsa-65", "slh-dsa-sha2-192s"];
const COMP_MNS2: &[&str] = &["ed25519", "ml-dsa-65"];
const COMP_CNSA2_KEM: &[&str] = &["ml-kem-1024"];
const COMP_CNSA2_MLDSA87: &[&str] = &["ml-dsa-87"];
const COMP_CNSA2_MLDSA87_SLH256S: &[&str] = &["ml-dsa-87", "slh-dsa-sha2-256s"];
const COMP_CNSA2_LMS: &[&str] = &["lms-sha256-m32-h20-w8"];

const _: () = assert!(SuiteId::Mne3X25519MlKem768Hqc3.as_str().len() == MNE3_SUITE_ID.len());

impl SuiteId {
    /// All ten registered suite identifiers in canonical registry order.
    pub const ALL: [Self; 10] = [
        Self::TlsX25519MlKem768,
        Self::Mne3X25519MlKem768Hqc3,
        Self::Mne2X25519MlKem768,
        Self::Mns3Ed25519MlDsa65Slh192s,
        Self::Mns2Ed25519MlDsa65,
        Self::Cnsa2TlsDraft06,
        Self::Cnsa2MlKem1024Aes256Gcm,
        Self::Cnsa2MlDsa87,
        Self::Cnsa2MlDsa87Slh256s,
        Self::Cnsa2ReleaseLmsSha256M32H20W8,
    ];

    /// Canonical wire string for this suite identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TlsX25519MlKem768 => "tls-x25519-mlkem768-r10024",
            Self::Mne3X25519MlKem768Hqc3 => MNE3_SUITE_ID,
            Self::Mne2X25519MlKem768 => "mne2-x25519-mlkem768-01",
            Self::Mns3Ed25519MlDsa65Slh192s => "mns3-ed25519-mldsa65-slh192s-01",
            Self::Mns2Ed25519MlDsa65 => "mns2-ed25519-mldsa65-01",
            Self::Cnsa2TlsDraft06 => "cnsa2-tls-draft06",
            Self::Cnsa2MlKem1024Aes256Gcm => "cnsa2-mlkem1024-aes256gcm-01",
            Self::Cnsa2MlDsa87 => "cnsa2-mldsa87-01",
            Self::Cnsa2MlDsa87Slh256s => "cnsa2-mldsa87-slh256s-01",
            Self::Cnsa2ReleaseLmsSha256M32H20W8 => "cnsa2-release-lms-sha256-m32-h20-w8-01",
        }
    }

    /// Parse a canonical wire suite identifier.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "tls-x25519-mlkem768-r10024" => Some(Self::TlsX25519MlKem768),
            "mne3-x25519-mlkem768-hqc3-r20261012-01" => Some(Self::Mne3X25519MlKem768Hqc3),
            "mne2-x25519-mlkem768-01" => Some(Self::Mne2X25519MlKem768),
            "mns3-ed25519-mldsa65-slh192s-01" => Some(Self::Mns3Ed25519MlDsa65Slh192s),
            "mns2-ed25519-mldsa65-01" => Some(Self::Mns2Ed25519MlDsa65),
            "cnsa2-tls-draft06" => Some(Self::Cnsa2TlsDraft06),
            "cnsa2-mlkem1024-aes256gcm-01" => Some(Self::Cnsa2MlKem1024Aes256Gcm),
            "cnsa2-mldsa87-01" => Some(Self::Cnsa2MlDsa87),
            "cnsa2-mldsa87-slh256s-01" => Some(Self::Cnsa2MlDsa87Slh256s),
            "cnsa2-release-lms-sha256-m32-h20-w8-01" => Some(Self::Cnsa2ReleaseLmsSha256M32H20W8),
            _ => None,
        }
    }

    /// Owning cryptographic profile for this suite.
    #[must_use]
    pub const fn profile(self) -> CryptoProfile {
        match self {
            Self::TlsX25519MlKem768
            | Self::Mne3X25519MlKem768Hqc3
            | Self::Mne2X25519MlKem768
            | Self::Mns3Ed25519MlDsa65Slh192s
            | Self::Mns2Ed25519MlDsa65 => CryptoProfile::HybridDefenseInDepth,
            Self::Cnsa2TlsDraft06
            | Self::Cnsa2MlKem1024Aes256Gcm
            | Self::Cnsa2MlDsa87
            | Self::Cnsa2MlDsa87Slh256s
            | Self::Cnsa2ReleaseLmsSha256M32H20W8 => CryptoProfile::Cnsa2_0,
        }
    }

    /// Functional category for this suite.
    #[must_use]
    pub const fn category(self) -> SuiteCategory {
        match self {
            Self::TlsX25519MlKem768 | Self::Cnsa2TlsDraft06 => SuiteCategory::Tls,
            Self::Mne3X25519MlKem768Hqc3
            | Self::Mne2X25519MlKem768
            | Self::Cnsa2MlKem1024Aes256Gcm => SuiteCategory::Envelope,
            Self::Mns3Ed25519MlDsa65Slh192s
            | Self::Mns2Ed25519MlDsa65
            | Self::Cnsa2MlDsa87
            | Self::Cnsa2MlDsa87Slh256s => SuiteCategory::Signature,
            Self::Cnsa2ReleaseLmsSha256M32H20W8 => SuiteCategory::ReleaseSignature,
        }
    }

    /// Ordered canonical component algorithm identifiers required by this suite.
    #[must_use]
    pub const fn component_algorithms(self) -> &'static [&'static str] {
        match self {
            Self::TlsX25519MlKem768 => COMP_TLS_HYBRID,
            Self::Mne3X25519MlKem768Hqc3 => COMP_MNE3,
            Self::Mne2X25519MlKem768 => COMP_MNE2,
            Self::Mns3Ed25519MlDsa65Slh192s => COMP_MNS3,
            Self::Mns2Ed25519MlDsa65 => COMP_MNS2,
            Self::Cnsa2TlsDraft06 | Self::Cnsa2MlKem1024Aes256Gcm => COMP_CNSA2_KEM,
            Self::Cnsa2MlDsa87 => COMP_CNSA2_MLDSA87,
            Self::Cnsa2MlDsa87Slh256s => COMP_CNSA2_MLDSA87_SLH256S,
            Self::Cnsa2ReleaseLmsSha256M32H20W8 => COMP_CNSA2_LMS,
        }
    }

    /// Production availability and stop-gate status for this suite.
    #[must_use]
    pub const fn production_availability(self) -> SuiteAvailability {
        match self {
            Self::Mne3X25519MlKem768Hqc3 => {
                SuiteAvailability::Unavailable(StopGateLimitation::ProtectedClassHqc)
            }
            Self::Cnsa2TlsDraft06 => {
                SuiteAvailability::Unavailable(StopGateLimitation::Cnsa2TlsDraft)
            }
            Self::Cnsa2ReleaseLmsSha256M32H20W8 => {
                SuiteAvailability::Unavailable(StopGateLimitation::Cnsa2ReleaseLms)
            }
            Self::TlsX25519MlKem768
            | Self::Mne2X25519MlKem768
            | Self::Mns3Ed25519MlDsa65Slh192s
            | Self::Mns2Ed25519MlDsa65
            | Self::Cnsa2MlKem1024Aes256Gcm
            | Self::Cnsa2MlDsa87
            | Self::Cnsa2MlDsa87Slh256s => SuiteAvailability::Available,
        }
    }

    /// Normative assurance label associated with this suite.
    #[must_use]
    pub const fn assurance_label(self) -> AssuranceLabel {
        match self {
            Self::TlsX25519MlKem768
            | Self::Mne3X25519MlKem768Hqc3
            | Self::Mns3Ed25519MlDsa65Slh192s => AssuranceLabel::FullDiversity,
            Self::Mne2X25519MlKem768 | Self::Mns2Ed25519MlDsa65 => AssuranceLabel::ReducedDiversity,
            Self::Cnsa2TlsDraft06
            | Self::Cnsa2MlKem1024Aes256Gcm
            | Self::Cnsa2MlDsa87
            | Self::Cnsa2ReleaseLmsSha256M32H20W8 => AssuranceLabel::CnsaSingleFamily,
            Self::Cnsa2MlDsa87Slh256s => AssuranceLabel::CnsaHashHedged,
        }
    }

    /// Returns `true` iff admitting this suite requires a cryptographically verified
    /// [`VerifiedProfileException`].
    #[must_use]
    pub const fn requires_exception(self) -> bool {
        matches!(self, Self::Mne2X25519MlKem768 | Self::Mns2Ed25519MlDsa65)
    }

    /// Return the narrowed [`EnvelopeSuite`] when this suite is an envelope suite.
    #[must_use]
    pub const fn as_envelope_suite(self) -> Option<EnvelopeSuite> {
        match self {
            Self::Mne3X25519MlKem768Hqc3 => Some(EnvelopeSuite::Mne3X25519MlKem768Hqc3),
            Self::Mne2X25519MlKem768 => Some(EnvelopeSuite::Mne2X25519MlKem768),
            Self::Cnsa2MlKem1024Aes256Gcm => Some(EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm),
            Self::TlsX25519MlKem768
            | Self::Mns3Ed25519MlDsa65Slh192s
            | Self::Mns2Ed25519MlDsa65
            | Self::Cnsa2TlsDraft06
            | Self::Cnsa2MlDsa87
            | Self::Cnsa2MlDsa87Slh256s
            | Self::Cnsa2ReleaseLmsSha256M32H20W8 => None,
        }
    }

    /// Return the narrowed [`SignatureSuite`] when this suite is a co-signature suite.
    #[must_use]
    pub const fn as_signature_suite(self) -> Option<SignatureSuite> {
        match self {
            Self::Mns3Ed25519MlDsa65Slh192s => Some(SignatureSuite::Mns3Ed25519MlDsa65Slh192s),
            Self::Mns2Ed25519MlDsa65 => Some(SignatureSuite::Mns2Ed25519MlDsa65),
            Self::Cnsa2MlDsa87 => Some(SignatureSuite::Cnsa2MlDsa87),
            Self::Cnsa2MlDsa87Slh256s => Some(SignatureSuite::Cnsa2MlDsa87Slh256s),
            Self::TlsX25519MlKem768
            | Self::Mne3X25519MlKem768Hqc3
            | Self::Mne2X25519MlKem768
            | Self::Cnsa2TlsDraft06
            | Self::Cnsa2MlKem1024Aes256Gcm
            | Self::Cnsa2ReleaseLmsSha256M32H20W8 => None,
        }
    }
}

impl fmt::Display for SuiteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Closed subset of registered application-envelope suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnvelopeSuite {
    /// `mne3-x25519-mlkem768-hqc3-r20261012-01` (mandatory for all six protected payload classes).
    Mne3X25519MlKem768Hqc3,
    /// `mne2-x25519-mlkem768-01` (exception-only under `hybrid-defense-in-depth`, unprotected classes).
    Mne2X25519MlKem768,
    /// `cnsa2-mlkem1024-aes256gcm-01` (`cnsa-2.0` application envelope).
    Cnsa2MlKem1024Aes256Gcm,
}

impl EnvelopeSuite {
    /// All registered application-envelope suites in canonical order.
    pub const ALL: [Self; 3] = [
        Self::Mne3X25519MlKem768Hqc3,
        Self::Mne2X25519MlKem768,
        Self::Cnsa2MlKem1024Aes256Gcm,
    ];

    /// Widen to [`SuiteId`].
    #[must_use]
    pub const fn as_suite_id(self) -> SuiteId {
        match self {
            Self::Mne3X25519MlKem768Hqc3 => SuiteId::Mne3X25519MlKem768Hqc3,
            Self::Mne2X25519MlKem768 => SuiteId::Mne2X25519MlKem768,
            Self::Cnsa2MlKem1024Aes256Gcm => SuiteId::Cnsa2MlKem1024Aes256Gcm,
        }
    }

    /// Canonical wire string for this envelope suite.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.as_suite_id().as_str()
    }

    /// Parse a canonical wire envelope suite string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        SuiteId::parse(raw).and_then(SuiteId::as_envelope_suite)
    }

    /// Owning cryptographic profile.
    #[must_use]
    pub const fn profile(self) -> CryptoProfile {
        self.as_suite_id().profile()
    }

    /// Ordered canonical KEM component algorithm identifiers.
    #[must_use]
    pub const fn component_algorithms(self) -> &'static [&'static str] {
        self.as_suite_id().component_algorithms()
    }
}

impl fmt::Display for EnvelopeSuite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Closed subset of registered co-signature suites admitted in `CoSignatureEnvelope`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureSuite {
    /// `mns3-ed25519-mldsa65-slh192s-01`.
    Mns3Ed25519MlDsa65Slh192s,
    /// `mns2-ed25519-mldsa65-01`.
    Mns2Ed25519MlDsa65,
    /// `cnsa2-mldsa87-01`.
    Cnsa2MlDsa87,
    /// `cnsa2-mldsa87-slh256s-01`.
    Cnsa2MlDsa87Slh256s,
}

impl SignatureSuite {
    /// All registered co-signature suites in canonical order.
    pub const ALL: [Self; 4] = [
        Self::Mns3Ed25519MlDsa65Slh192s,
        Self::Mns2Ed25519MlDsa65,
        Self::Cnsa2MlDsa87,
        Self::Cnsa2MlDsa87Slh256s,
    ];

    /// Widen to [`SuiteId`].
    #[must_use]
    pub const fn as_suite_id(self) -> SuiteId {
        match self {
            Self::Mns3Ed25519MlDsa65Slh192s => SuiteId::Mns3Ed25519MlDsa65Slh192s,
            Self::Mns2Ed25519MlDsa65 => SuiteId::Mns2Ed25519MlDsa65,
            Self::Cnsa2MlDsa87 => SuiteId::Cnsa2MlDsa87,
            Self::Cnsa2MlDsa87Slh256s => SuiteId::Cnsa2MlDsa87Slh256s,
        }
    }

    /// Canonical wire string for this signature suite.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.as_suite_id().as_str()
    }

    /// Parse a canonical wire signature suite string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        SuiteId::parse(raw).and_then(SuiteId::as_signature_suite)
    }

    /// Owning cryptographic profile.
    #[must_use]
    pub const fn profile(self) -> CryptoProfile {
        self.as_suite_id().profile()
    }

    /// Ordered canonical signature component algorithm identifiers.
    #[must_use]
    pub const fn component_algorithms(self) -> &'static [&'static str] {
        self.as_suite_id().component_algorithms()
    }

    /// Ordered classical (non-post-quantum) component algorithm identifiers in this suite.
    #[must_use]
    pub const fn classical_component_algorithms(self) -> &'static [&'static str] {
        match self {
            Self::Mns3Ed25519MlDsa65Slh192s | Self::Mns2Ed25519MlDsa65 => &["ed25519"],
            Self::Cnsa2MlDsa87 | Self::Cnsa2MlDsa87Slh256s => &[],
        }
    }

    /// Return `true` iff `algorithm` is a classical (non-post-quantum) component of this suite.
    #[must_use]
    pub fn is_classical_component(self, algorithm: &str) -> bool {
        self.classical_component_algorithms().contains(&algorithm)
    }
}

impl fmt::Display for SignatureSuite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Closed set of twenty-five cryptographic signature domains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureDomain {
    /// Control-plane delivery signature (`delivery`).
    Delivery,
    /// Human or policy tenant authorization (`tenant-authorization`).
    TenantAuthorization,
    /// Tamper-evident audit evidence record (`evidence`).
    Evidence,
    /// Content-addressed artifact or bundle manifest (`content-manifest`).
    ContentManifest,
    /// Trust-root, profile-selection, or exception governance update (`trust-root-update`).
    TrustRootUpdate,
    /// Online key-exchange handshake authentication (`handshake-authentication`).
    HandshakeAuthentication,
    /// Time-bounded execution transport or legacy-mechanism exception (`execution-exception`).
    ExecutionException,
    /// Local privileged host-adapter action authorization (`host-ipc-authorization`).
    HostIpcAuthorization,
    /// Machine custody attestation authenticating sealed protected envelopes (`custody-attestation`).
    CustodyAttestation,
    /// Governance-signed registration of tenant custody authority key sets
    /// (`custody-authority-registration`).
    CustodyAuthorityRegistration,
    /// Out-of-band independent verifier authorization for high-impact agentless steps
    /// (`independent-verifier-authorization`).
    IndependentVerifierAuthorization,
    /// Policy `AutoCorrect` lifecycle authorization (`policy-autocorrect-authorization`).
    PolicyAutoCorrectAuthorization,
    /// Authenticated policy ownership ledger snapshot (`policy-ownership-ledger`).
    PolicyOwnershipLedger,
    /// Authenticated policy complete desired-scope declaration (`policy-desired-scope`).
    PolicyDesiredScope,
    /// Authenticated policy three-way prune deletion confirmation (`policy-deletion-confirmation`).
    PolicyDeletionConfirmation,
    /// Governance-approved compliance pack distribution rights (`policy-distribution-rights`).
    PolicyDistributionRights,
    /// Governance-attested complete legal-hold snapshot (`policy-legal-hold-snapshot`).
    PolicyLegalHoldSnapshot,
    /// Governance-attested retention provenance and obligations snapshot
    /// (`policy-retention-provenance`).
    PolicyRetentionProvenance,
    /// Signed patch catalog snapshot (`patch-catalog-snapshot`).
    PatchCatalogSnapshot,
    /// Signed air-gapped offline patch catalog bundle (`patch-offline-bundle`).
    PatchOfflineBundle,
    /// Governance-signed time-bounded decision not to patch (`patch-decision-not-to-patch`).
    PatchDecisionNotToPatch,
    /// Dual-approver emergency release-age waiver (`patch-emergency-age-waiver`).
    PatchEmergencyAgeWaiver,
    /// Endpoint-signed disconnected campaign pause receipt (`patch-pause-receipt`).
    PatchPauseReceipt,
    /// Laboratory-signed reversal-fixture witness attestation (`patch-reversal-fixture`).
    PatchReversalFixture,
    /// Independent freshness-anchor checkpoint, acknowledgement, head, and rollover (`freshness-anchor`).
    FreshnessAnchor,
}

impl SignatureDomain {
    /// All twenty-five registered signature domains in canonical order.
    pub const ALL: [Self; 25] = [
        Self::Delivery,
        Self::TenantAuthorization,
        Self::Evidence,
        Self::ContentManifest,
        Self::TrustRootUpdate,
        Self::HandshakeAuthentication,
        Self::ExecutionException,
        Self::HostIpcAuthorization,
        Self::CustodyAttestation,
        Self::CustodyAuthorityRegistration,
        Self::IndependentVerifierAuthorization,
        Self::PolicyAutoCorrectAuthorization,
        Self::PolicyOwnershipLedger,
        Self::PolicyDesiredScope,
        Self::PolicyDeletionConfirmation,
        Self::PolicyDistributionRights,
        Self::PolicyLegalHoldSnapshot,
        Self::PolicyRetentionProvenance,
        Self::PatchCatalogSnapshot,
        Self::PatchOfflineBundle,
        Self::PatchDecisionNotToPatch,
        Self::PatchEmergencyAgeWaiver,
        Self::PatchPauseReceipt,
        Self::PatchReversalFixture,
        Self::FreshnessAnchor,
    ];

    /// Canonical wire string for this domain.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Delivery => "delivery",
            Self::TenantAuthorization => "tenant-authorization",
            Self::Evidence => "evidence",
            Self::ContentManifest => "content-manifest",
            Self::TrustRootUpdate => "trust-root-update",
            Self::HandshakeAuthentication => "handshake-authentication",
            Self::ExecutionException => "execution-exception",
            Self::HostIpcAuthorization => "host-ipc-authorization",
            Self::CustodyAttestation => "custody-attestation",
            Self::CustodyAuthorityRegistration => "custody-authority-registration",
            Self::IndependentVerifierAuthorization => "independent-verifier-authorization",
            Self::PolicyAutoCorrectAuthorization => "policy-autocorrect-authorization",
            Self::PolicyOwnershipLedger => "policy-ownership-ledger",
            Self::PolicyDesiredScope => "policy-desired-scope",
            Self::PolicyDeletionConfirmation => "policy-deletion-confirmation",
            Self::PolicyDistributionRights => "policy-distribution-rights",
            Self::PolicyLegalHoldSnapshot => "policy-legal-hold-snapshot",
            Self::PolicyRetentionProvenance => "policy-retention-provenance",
            Self::PatchCatalogSnapshot => "patch-catalog-snapshot",
            Self::PatchOfflineBundle => "patch-offline-bundle",
            Self::PatchDecisionNotToPatch => "patch-decision-not-to-patch",
            Self::PatchEmergencyAgeWaiver => "patch-emergency-age-waiver",
            Self::PatchPauseReceipt => "patch-pause-receipt",
            Self::PatchReversalFixture => "patch-reversal-fixture",
            Self::FreshnessAnchor => "freshness-anchor",
        }
    }

    /// Parse a canonical wire signature domain string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "delivery" => Some(Self::Delivery),
            "tenant-authorization" => Some(Self::TenantAuthorization),
            "evidence" => Some(Self::Evidence),
            "content-manifest" => Some(Self::ContentManifest),
            "trust-root-update" => Some(Self::TrustRootUpdate),
            "handshake-authentication" => Some(Self::HandshakeAuthentication),
            "execution-exception" => Some(Self::ExecutionException),
            "host-ipc-authorization" => Some(Self::HostIpcAuthorization),
            "custody-attestation" => Some(Self::CustodyAttestation),
            "custody-authority-registration" => Some(Self::CustodyAuthorityRegistration),
            "independent-verifier-authorization" => Some(Self::IndependentVerifierAuthorization),
            "policy-autocorrect-authorization" => Some(Self::PolicyAutoCorrectAuthorization),
            "policy-ownership-ledger" => Some(Self::PolicyOwnershipLedger),
            "policy-desired-scope" => Some(Self::PolicyDesiredScope),
            "policy-deletion-confirmation" => Some(Self::PolicyDeletionConfirmation),
            "policy-distribution-rights" => Some(Self::PolicyDistributionRights),
            "policy-legal-hold-snapshot" => Some(Self::PolicyLegalHoldSnapshot),
            "policy-retention-provenance" => Some(Self::PolicyRetentionProvenance),
            "patch-catalog-snapshot" => Some(Self::PatchCatalogSnapshot),
            "patch-offline-bundle" => Some(Self::PatchOfflineBundle),
            "patch-decision-not-to-patch" => Some(Self::PatchDecisionNotToPatch),
            "patch-emergency-age-waiver" => Some(Self::PatchEmergencyAgeWaiver),
            "patch-pause-receipt" => Some(Self::PatchPauseReceipt),
            "patch-reversal-fixture" => Some(Self::PatchReversalFixture),
            "freshness-anchor" => Some(Self::FreshnessAnchor),
            _ => None,
        }
    }

    /// Context-aware UTF-8 context string (`"munio/01/" + domain`) for ML-DSA and SLH-DSA.
    #[must_use]
    pub const fn context_string(self) -> &'static str {
        match self {
            Self::Delivery => "munio/01/delivery",
            Self::TenantAuthorization => "munio/01/tenant-authorization",
            Self::Evidence => "munio/01/evidence",
            Self::ContentManifest => "munio/01/content-manifest",
            Self::TrustRootUpdate => "munio/01/trust-root-update",
            Self::HandshakeAuthentication => "munio/01/handshake-authentication",
            Self::ExecutionException => "munio/01/execution-exception",
            Self::HostIpcAuthorization => "munio/01/host-ipc-authorization",
            Self::CustodyAttestation => "munio/01/custody-attestation",
            Self::CustodyAuthorityRegistration => "munio/01/custody-authority-registration",
            Self::IndependentVerifierAuthorization => "munio/01/independent-verifier-authorization",
            Self::PolicyAutoCorrectAuthorization => "munio/01/policy-autocorrect-authorization",
            Self::PolicyOwnershipLedger => "munio/01/policy-ownership-ledger",
            Self::PolicyDesiredScope => "munio/01/policy-desired-scope",
            Self::PolicyDeletionConfirmation => "munio/01/policy-deletion-confirmation",
            Self::PolicyDistributionRights => "munio/01/policy-distribution-rights",
            Self::PolicyLegalHoldSnapshot => "munio/01/policy-legal-hold-snapshot",
            Self::PolicyRetentionProvenance => "munio/01/policy-retention-provenance",
            Self::PatchCatalogSnapshot => "munio/01/patch-catalog-snapshot",
            Self::PatchOfflineBundle => "munio/01/patch-offline-bundle",
            Self::PatchDecisionNotToPatch => "munio/01/patch-decision-not-to-patch",
            Self::PatchEmergencyAgeWaiver => "munio/01/patch-emergency-age-waiver",
            Self::PatchPauseReceipt => "munio/01/patch-pause-receipt",
            Self::PatchReversalFixture => "munio/01/patch-reversal-fixture",
            Self::FreshnessAnchor => "munio/01/freshness-anchor",
        }
    }

    /// Returns `true` iff this domain admits `cnsa2-mldsa87-slh256s-01`.
    ///
    /// Includes [`Self::ExecutionException`], [`Self::CustodyAuthorityRegistration`],
    /// [`Self::FreshnessAnchor`], the seven dedicated policy governance/audit domains, and the six
    /// dedicated patch governance/audit domains because transport/legacy-mechanism exceptions,
    /// custody-authority registrations, freshness-anchor checkpoints, policy records, and signed
    /// patch catalogs, bundles, decisions, waivers, pause receipts, and reversal fixtures must
    /// remain verifiable with hash-hedged signatures in long-horizon audit trails under `cnsa-2.0`.
    #[must_use]
    pub const fn admits_cnsa_hash_hedged(self) -> bool {
        matches!(
            self,
            Self::TrustRootUpdate
                | Self::Evidence
                | Self::ExecutionException
                | Self::CustodyAuthorityRegistration
                | Self::PolicyAutoCorrectAuthorization
                | Self::PolicyOwnershipLedger
                | Self::PolicyDesiredScope
                | Self::PolicyDeletionConfirmation
                | Self::PolicyDistributionRights
                | Self::PolicyLegalHoldSnapshot
                | Self::PolicyRetentionProvenance
                | Self::PatchCatalogSnapshot
                | Self::PatchOfflineBundle
                | Self::PatchDecisionNotToPatch
                | Self::PatchEmergencyAgeWaiver
                | Self::PatchPauseReceipt
                | Self::PatchReversalFixture
                | Self::FreshnessAnchor
        )
    }

    /// Returns `true` for long-lived governance/evidence/anchor domains that emit the
    /// `reduced-family-diversity` warning under `cnsa-2.0`.
    ///
    /// [`Self::ExecutionException`], [`Self::CustodyAuthorityRegistration`],
    /// [`Self::IndependentVerifierAuthorization`], [`Self::FreshnessAnchor`], the seven dedicated
    /// policy domains, and the six dedicated patch domains are intentionally classified here
    /// because waiving a default transport/mechanism floor, registering custody authorities,
    /// issuing out-of-band independent verifier authorizations, anchoring freshness checkpoints,
    /// signing policy governance records, or signing patch catalogs, air-gapped bundles, risk
    /// decisions, release-age waivers, pause receipts, and reversal fixtures is a governance/audit
    /// decision whose record must surface reduced family diversity under `cnsa-2.0`.
    #[must_use]
    pub const fn is_long_lived_governance_domain(self) -> bool {
        matches!(
            self,
            Self::TenantAuthorization
                | Self::TrustRootUpdate
                | Self::Evidence
                | Self::ExecutionException
                | Self::CustodyAuthorityRegistration
                | Self::IndependentVerifierAuthorization
                | Self::PolicyAutoCorrectAuthorization
                | Self::PolicyOwnershipLedger
                | Self::PolicyDesiredScope
                | Self::PolicyDeletionConfirmation
                | Self::PolicyDistributionRights
                | Self::PolicyLegalHoldSnapshot
                | Self::PolicyRetentionProvenance
                | Self::PatchCatalogSnapshot
                | Self::PatchOfflineBundle
                | Self::PatchDecisionNotToPatch
                | Self::PatchEmergencyAgeWaiver
                | Self::PatchPauseReceipt
                | Self::PatchReversalFixture
                | Self::FreshnessAnchor
        )
    }
}

impl fmt::Display for SignatureDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

const _: () = {
    assert!(SignatureDomain::ALL.len() == 25);
    assert!(SignatureDomain::Delivery.context_string().len() <= MAX_SIGNATURE_CONTEXT_BYTES);
    assert!(
        SignatureDomain::TenantAuthorization.context_string().len() <= MAX_SIGNATURE_CONTEXT_BYTES
    );
    assert!(SignatureDomain::Evidence.context_string().len() <= MAX_SIGNATURE_CONTEXT_BYTES);
    assert!(SignatureDomain::ContentManifest.context_string().len() <= MAX_SIGNATURE_CONTEXT_BYTES);
    assert!(SignatureDomain::TrustRootUpdate.context_string().len() <= MAX_SIGNATURE_CONTEXT_BYTES);
    assert!(
        SignatureDomain::HandshakeAuthentication
            .context_string()
            .len()
            <= MAX_SIGNATURE_CONTEXT_BYTES
    );
    assert!(
        SignatureDomain::ExecutionException.context_string().len() <= MAX_SIGNATURE_CONTEXT_BYTES
    );
    assert!(
        SignatureDomain::HostIpcAuthorization.context_string().len() <= MAX_SIGNATURE_CONTEXT_BYTES
    );
    assert!(
        SignatureDomain::CustodyAttestation.context_string().len() <= MAX_SIGNATURE_CONTEXT_BYTES
    );
    assert!(
        SignatureDomain::CustodyAuthorityRegistration
            .context_string()
            .len()
            <= MAX_SIGNATURE_CONTEXT_BYTES
    );
    assert!(
        SignatureDomain::IndependentVerifierAuthorization
            .context_string()
            .len()
            <= MAX_SIGNATURE_CONTEXT_BYTES
    );
    assert!(
        SignatureDomain::PolicyAutoCorrectAuthorization
            .context_string()
            .len()
            <= MAX_SIGNATURE_CONTEXT_BYTES
    );
    assert!(
        SignatureDomain::PolicyOwnershipLedger
            .context_string()
            .len()
            <= MAX_SIGNATURE_CONTEXT_BYTES
    );
    assert!(
        SignatureDomain::PolicyDesiredScope.context_string().len() <= MAX_SIGNATURE_CONTEXT_BYTES
    );
    assert!(
        SignatureDomain::PolicyDeletionConfirmation
            .context_string()
            .len()
            <= MAX_SIGNATURE_CONTEXT_BYTES
    );
    assert!(
        SignatureDomain::PolicyDistributionRights
            .context_string()
            .len()
            <= MAX_SIGNATURE_CONTEXT_BYTES
    );
    assert!(
        SignatureDomain::PolicyLegalHoldSnapshot
            .context_string()
            .len()
            <= MAX_SIGNATURE_CONTEXT_BYTES
    );
    assert!(
        SignatureDomain::PolicyRetentionProvenance
            .context_string()
            .len()
            <= MAX_SIGNATURE_CONTEXT_BYTES
    );
    assert!(
        SignatureDomain::PatchCatalogSnapshot.context_string().len() <= MAX_SIGNATURE_CONTEXT_BYTES
    );
    assert!(
        SignatureDomain::PatchOfflineBundle.context_string().len() <= MAX_SIGNATURE_CONTEXT_BYTES
    );
    assert!(
        SignatureDomain::PatchDecisionNotToPatch
            .context_string()
            .len()
            <= MAX_SIGNATURE_CONTEXT_BYTES
    );
    assert!(
        SignatureDomain::PatchEmergencyAgeWaiver
            .context_string()
            .len()
            <= MAX_SIGNATURE_CONTEXT_BYTES
    );
    assert!(
        SignatureDomain::PatchPauseReceipt.context_string().len() <= MAX_SIGNATURE_CONTEXT_BYTES
    );
    assert!(
        SignatureDomain::PatchReversalFixture.context_string().len() <= MAX_SIGNATURE_CONTEXT_BYTES
    );
    assert!(SignatureDomain::FreshnessAnchor.context_string().len() <= MAX_SIGNATURE_CONTEXT_BYTES);
};

/// Closed set of four assurance labels bound into negotiations, envelopes, and telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AssuranceLabel {
    /// Unmodified three-family hybrid defense-in-depth (`full-diversity`).
    FullDiversity,
    /// Two-family hybrid suite operating under a signed exception (`reduced-diversity`).
    ReducedDiversity,
    /// Single-family CNSA 2.0 suite (`cnsa-single-family`).
    CnsaSingleFamily,
    /// CNSA 2.0 suite paired with stateless hash-based hedge (`cnsa-hash-hedged`).
    CnsaHashHedged,
}

impl AssuranceLabel {
    /// All four registered assurance labels in canonical order.
    pub const ALL: [Self; 4] = [
        Self::FullDiversity,
        Self::ReducedDiversity,
        Self::CnsaSingleFamily,
        Self::CnsaHashHedged,
    ];

    /// Canonical wire string for this assurance label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FullDiversity => "full-diversity",
            Self::ReducedDiversity => "reduced-diversity",
            Self::CnsaSingleFamily => "cnsa-single-family",
            Self::CnsaHashHedged => "cnsa-hash-hedged",
        }
    }

    /// Parse a canonical wire assurance label.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "full-diversity" => Some(Self::FullDiversity),
            "reduced-diversity" => Some(Self::ReducedDiversity),
            "cnsa-single-family" => Some(Self::CnsaSingleFamily),
            "cnsa-hash-hedged" => Some(Self::CnsaHashHedged),
            _ => None,
        }
    }
}

impl fmt::Display for AssuranceLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Scope authorized by a cryptographically verified [`VerifiedProfileException`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExceptionScope {
    /// Reduced hybrid application-envelope exception (`mne2`) bound to a specific non-protected
    /// [`PayloadClass`].
    EnvelopePayloadClass(PayloadClass),
    /// Reduced hybrid co-signature exception (`mns2`) bound to a specific [`SignatureDomain`].
    SignatureDomain(SignatureDomain),
}

/// Immutable trust-root identity binding a verified governance witness to the configured
/// trust-root key-set digest and root epoch that authenticated it.
///
/// External crates cannot construct arbitrary bindings; instances are minted exclusively by
/// [`crate::verify::GovernanceTrustRootRegister`] when validating configured trust-root entries
/// and carried onto [`VerifiedProfileSelection`] and [`VerifiedProfileException`].
#[derive(Debug, Clone, Copy, Eq)]
pub struct GovernanceTrustRootBinding {
    keyset_digest: Sha512Digest,
    root_epoch: u64,
}

impl core::hash::Hash for GovernanceTrustRootBinding {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.keyset_digest.hash(state);
        self.root_epoch.hash(state);
    }
}

impl PartialEq for GovernanceTrustRootBinding {
    fn eq(&self, other: &Self) -> bool {
        let a = self.keyset_digest.as_bytes();
        let b = other.keyset_digest.as_bytes();
        let diff = (u64::from_le_bytes([a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]])
            ^ u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
            | (u64::from_le_bytes([a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15]])
                ^ u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]))
            | (u64::from_le_bytes([a[16], a[17], a[18], a[19], a[20], a[21], a[22], a[23]])
                ^ u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]))
            | (u64::from_le_bytes([a[24], a[25], a[26], a[27], a[28], a[29], a[30], a[31]])
                ^ u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]))
            | (u64::from_le_bytes([a[32], a[33], a[34], a[35], a[36], a[37], a[38], a[39]])
                ^ u64::from_le_bytes([b[32], b[33], b[34], b[35], b[36], b[37], b[38], b[39]]))
            | (u64::from_le_bytes([a[40], a[41], a[42], a[43], a[44], a[45], a[46], a[47]])
                ^ u64::from_le_bytes([b[40], b[41], b[42], b[43], b[44], b[45], b[46], b[47]]))
            | (u64::from_le_bytes([a[48], a[49], a[50], a[51], a[52], a[53], a[54], a[55]])
                ^ u64::from_le_bytes([b[48], b[49], b[50], b[51], b[52], b[53], b[54], b[55]]))
            | (u64::from_le_bytes([a[56], a[57], a[58], a[59], a[60], a[61], a[62], a[63]])
                ^ u64::from_le_bytes([b[56], b[57], b[58], b[59], b[60], b[61], b[62], b[63]]));
        diff == 0 && self.root_epoch == other.root_epoch
    }
}

impl GovernanceTrustRootBinding {
    pub(crate) const fn from_configured(keyset_digest: Sha512Digest, root_epoch: u64) -> Self {
        Self {
            keyset_digest,
            root_epoch,
        }
    }

    /// Canonical SHA-512 digest of the configured governance trust-root entry.
    #[must_use]
    pub const fn keyset_digest(&self) -> &Sha512Digest {
        &self.keyset_digest
    }

    /// Monotonic root epoch of the configured governance trust-root entry.
    #[must_use]
    pub const fn root_epoch(&self) -> u64 {
        self.root_epoch
    }
}

/// Cryptographically verified `CryptoProfileSelection` witness bound to a `(profile,
/// profile_epoch)` pair, its configured [`GovernanceTrustRootBinding`], and its canonical SHA-512
/// subject digest.
///
/// External crates cannot construct this type from raw digests; instances are minted exclusively
/// by [`crate::verify::verify_profile_selection_envelope`] after strict AND verification against a
/// configured [`crate::verify::GovernanceTrustRoot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedProfileSelection {
    digest: Sha512Digest,
    profile: CryptoProfile,
    profile_epoch: u64,
    trust_root: GovernanceTrustRootBinding,
}

impl VerifiedProfileSelection {
    pub(crate) const fn from_verified(
        digest: Sha512Digest,
        profile: CryptoProfile,
        profile_epoch: u64,
        trust_root: GovernanceTrustRootBinding,
    ) -> Self {
        Self {
            digest,
            profile,
            profile_epoch,
            trust_root,
        }
    }

    /// Canonical SHA-512 digest of the signed profile-selection governance record.
    #[must_use]
    pub const fn digest(&self) -> &Sha512Digest {
        &self.digest
    }

    /// Cryptographic profile authorized by this selection record.
    #[must_use]
    pub const fn profile(&self) -> CryptoProfile {
        self.profile
    }

    /// Profile epoch authorized by this selection record.
    #[must_use]
    pub const fn profile_epoch(&self) -> u64 {
        self.profile_epoch
    }

    /// Configured trust-root identity that authenticated this selection witness.
    #[must_use]
    pub const fn trust_root(&self) -> GovernanceTrustRootBinding {
        self.trust_root
    }
}

/// Cryptographically verified `ProfileException` witness authorizing one reduced hybrid suite
/// (`mne2` or `mns2`) for an exact `(profile, profile_epoch, suite, scope)` tuple under a
/// configured [`GovernanceTrustRootBinding`].
///
/// External crates cannot construct this type from raw digests; instances are minted exclusively
/// by [`crate::verify::verify_profile_exception_envelope`] after strict AND verification against a
/// configured [`crate::verify::GovernanceTrustRoot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedProfileException {
    digest: Sha512Digest,
    profile: CryptoProfile,
    profile_epoch: u64,
    suite: SuiteId,
    scope: ExceptionScope,
    trust_root: GovernanceTrustRootBinding,
}

impl VerifiedProfileException {
    pub(crate) const fn from_verified(
        digest: Sha512Digest,
        profile: CryptoProfile,
        profile_epoch: u64,
        suite: SuiteId,
        scope: ExceptionScope,
        trust_root: GovernanceTrustRootBinding,
    ) -> Self {
        Self {
            digest,
            profile,
            profile_epoch,
            suite,
            scope,
            trust_root,
        }
    }

    /// Canonical SHA-512 digest of the signed profile-exception governance record.
    #[must_use]
    pub const fn digest(&self) -> &Sha512Digest {
        &self.digest
    }

    /// Cryptographic profile bound into this exception record.
    #[must_use]
    pub const fn profile(&self) -> CryptoProfile {
        self.profile
    }

    /// Profile epoch bound into this exception record.
    #[must_use]
    pub const fn profile_epoch(&self) -> u64 {
        self.profile_epoch
    }

    /// Reduced suite identifier authorized by this exception record.
    #[must_use]
    pub const fn suite(&self) -> SuiteId {
        self.suite
    }

    /// Payload-class or signature-domain scope authorized by this exception record.
    #[must_use]
    pub const fn scope(&self) -> ExceptionScope {
        self.scope
    }

    /// Configured trust-root identity that authenticated this exception witness.
    #[must_use]
    pub const fn trust_root(&self) -> GovernanceTrustRootBinding {
        self.trust_root
    }
}

/// Validated cryptographic policy decision returned by envelope and signature policy evaluators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyDecision {
    /// Active cryptographic profile.
    pub profile: CryptoProfile,
    /// Admitted suite identifier.
    pub suite: SuiteId,
    /// Derived and verified assurance label.
    pub assurance_label: AssuranceLabel,
    /// Whether the `reduced-family-diversity` warning and `crypto_reduced_family_diversity=true`
    /// telemetry flag must be emitted.
    pub crypto_reduced_family_diversity: bool,
}

impl PolicyDecision {
    /// Return the normative warning string when reduced-family diversity telemetry is active.
    #[must_use]
    pub const fn warning(self) -> Option<&'static str> {
        if self.crypto_reduced_family_diversity {
            Some(REDUCED_FAMILY_DIVERSITY_WARNING)
        } else {
            None
        }
    }
}

/// Typed policy refusal returned when a profile, suite, domain, class, or availability invariant
/// is violated. Every error maps deterministically to `crypto_profile_unavailable` (exit code 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptoPolicyError {
    /// Suite belongs to a different cryptographic profile than the active tenant profile.
    SuiteNotAdmittedByProfile {
        /// Active cryptographic profile.
        profile: CryptoProfile,
        /// Rejected suite identifier.
        suite: SuiteId,
    },
    /// Protected payload class strictly requires `mne3-x25519-mlkem768-hqc3-r20261012-01` with no
    /// fallback or exception waiver.
    ProtectedClassRequiresMne3 {
        /// Protected payload class.
        payload_class: PayloadClass,
        /// Rejected envelope suite.
        suite: EnvelopeSuite,
    },
    /// Reduced two-family hybrid suite (`mne2`/`mns2`) requires a signed `ProfileException` ref.
    ExceptionRequiredForReducedSuite {
        /// Reduced suite that lacked an exception reference.
        suite: SuiteId,
    },
    /// Full-diversity or CNSA 2.0 suites forbid a non-null `ProfileException` reference.
    ExceptionForbiddenForSuite {
        /// Suite that forbids an exception reference.
        suite: SuiteId,
    },
    /// Non-null verified `CryptoProfileSelection` witness is required for `cnsa-2.0` and for all
    /// non-genesis (`profile_epoch > 0`) hybrid configurations.
    SelectionRefRequired {
        /// Active cryptographic profile.
        profile: CryptoProfile,
        /// Active profile epoch.
        profile_epoch: u64,
    },
    /// Supplied [`VerifiedProfileSelection`] does not match the active `(profile, profile_epoch)`.
    SelectionScopeMismatch {
        /// Active cryptographic profile required by the caller.
        expected_profile: CryptoProfile,
        /// Active profile epoch required by the caller.
        expected_epoch: u64,
        /// Cryptographic profile carried by the verified selection witness.
        verified_profile: CryptoProfile,
        /// Profile epoch carried by the verified selection witness.
        verified_epoch: u64,
    },
    /// Supplied [`VerifiedProfileException`] does not match the requested `(profile,
    /// profile_epoch, suite, scope)`.
    ExceptionScopeMismatch {
        /// Reduced suite for which the exception scope did not match.
        suite: SuiteId,
    },
    /// `cnsa2-mldsa87-slh256s-01` is admitted only in CNSA hash-hedged governance, audit, and
    /// anchor domains (see [`SignatureDomain::admits_cnsa_hash_hedged`]).
    CnsaHashHedgedDomainNotAdmitted {
        /// Rejected signature domain.
        domain: SignatureDomain,
    },
    /// Caller-supplied assurance label disagrees with the suite-derived normative label.
    AssuranceLabelMismatch {
        /// Normative label required by policy.
        expected: AssuranceLabel,
        /// Conflicting label presented by the caller.
        observed: AssuranceLabel,
    },
    /// Suite is fail-closed in production under a stop-gate limitation.
    SuiteUnavailable(StopGateLimitation),
    /// Supplied governance witness was authenticated under a different trust root than the
    /// caller's expected configured trust root, or no expected trust root was provided to anchor
    /// the witness.
    TrustRootBindingMismatch,
    /// Local and peer supported suite lists share no admitted suite for `(profile, category)`.
    NoCommonSuite {
        /// Active cryptographic profile.
        profile: CryptoProfile,
        /// Suite category being negotiated.
        category: SuiteCategory,
    },
}

impl CryptoPolicyError {
    /// Canonical machine error code (`"crypto_profile_unavailable"`).
    #[must_use]
    pub const fn code(self) -> &'static str {
        let _ = self;
        CRYPTO_PROFILE_UNAVAILABLE_CODE
    }

    /// Canonical CLI exit code (`MunioExitCode::CryptoProfileUnavailable`, numeric `8`).
    #[must_use]
    pub const fn exit_code(self) -> MunioExitCode {
        let _ = self;
        MunioExitCode::CryptoProfileUnavailable
    }
}

impl fmt::Display for CryptoPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SuiteNotAdmittedByProfile { profile, suite } => {
                write!(f, "suite `{suite}` is not admitted by profile `{profile}`")
            }
            Self::ProtectedClassRequiresMne3 {
                payload_class,
                suite,
            } => write!(
                f,
                "protected payload class `{}` strictly requires `{MNE3_SUITE_ID}`, got `{suite}`",
                payload_class.as_str()
            ),
            Self::ExceptionRequiredForReducedSuite { suite } => {
                write!(
                    f,
                    "reduced hybrid suite `{suite}` requires a signed profile exception reference"
                )
            }
            Self::ExceptionForbiddenForSuite { suite } => {
                write!(
                    f,
                    "suite `{suite}` forbids a non-null profile exception reference"
                )
            }
            Self::SelectionRefRequired {
                profile,
                profile_epoch,
            } => write!(
                f,
                "profile `{profile}` at epoch {profile_epoch} requires a verified profile selection witness"
            ),
            Self::SelectionScopeMismatch {
                expected_profile,
                expected_epoch,
                verified_profile,
                verified_epoch,
            } => write!(
                f,
                "verified profile selection witness is bound to `{verified_profile}` epoch {verified_epoch}, expected `{expected_profile}` epoch {expected_epoch}"
            ),
            Self::ExceptionScopeMismatch { suite } => write!(
                f,
                "verified profile exception witness scope does not match reduced suite `{suite}`"
            ),
            Self::CnsaHashHedgedDomainNotAdmitted { domain } => write!(
                f,
                "cnsa2-mldsa87-slh256s-01 is admitted only in CNSA hash-hedged governance, audit, and anchor domains, got `{domain}`"
            ),
            Self::AssuranceLabelMismatch { expected, observed } => write!(
                f,
                "assurance label mismatch: expected `{expected}`, got `{observed}`"
            ),
            Self::SuiteUnavailable(limitation) => {
                write!(f, "suite is unavailable in production ({limitation})")
            }
            Self::TrustRootBindingMismatch => f.write_str(
                "verified governance witness is not bound to the expected configured trust root",
            ),
            Self::NoCommonSuite { profile, category } => write!(
                f,
                "no common admitted `{category}` suite available under profile `{profile}`"
            ),
        }
    }
}

impl core::error::Error for CryptoPolicyError {}

fn check_trust_root_binding(
    witness_root: GovernanceTrustRootBinding,
    expected_trust_root: Option<&GovernanceTrustRootBinding>,
) -> Result<(), CryptoPolicyError> {
    match expected_trust_root {
        Some(expected) if *expected == witness_root => Ok(()),
        _ => Err(CryptoPolicyError::TrustRootBindingMismatch),
    }
}

fn check_selection_ref(
    profile: CryptoProfile,
    profile_epoch: u64,
    selection: Option<&VerifiedProfileSelection>,
    expected_trust_root: Option<&GovernanceTrustRootBinding>,
) -> Result<(), CryptoPolicyError> {
    if let Some(verified) = selection {
        check_trust_root_binding(verified.trust_root(), expected_trust_root)?;
        if verified.profile() != profile || verified.profile_epoch() != profile_epoch {
            return Err(CryptoPolicyError::SelectionScopeMismatch {
                expected_profile: profile,
                expected_epoch: profile_epoch,
                verified_profile: verified.profile(),
                verified_epoch: verified.profile_epoch(),
            });
        }
        return Ok(());
    }
    if !(profile == CryptoProfile::HybridDefenseInDepth && profile_epoch == 0) {
        return Err(CryptoPolicyError::SelectionRefRequired {
            profile,
            profile_epoch,
        });
    }
    Ok(())
}

/// Evaluate the closed application-envelope policy matrix for `(profile, suite, payload_class)`.
///
/// Enforces:
/// - `selection` is `None` only for `hybrid-defense-in-depth` at genesis `profile_epoch == 0`,
///   and any supplied [`VerifiedProfileSelection`] or [`VerifiedProfileException`] matches the
///   caller's configured `expected_trust_root`,
/// - any supplied [`VerifiedProfileSelection`] matches `(profile, profile_epoch)`,
/// - strict profile-to-suite binding (zero cross-profile mixing),
/// - all six protected [`PayloadClass`] variants strictly require `mne3` with zero fallback or
///   exception waiver,
/// - `mne3` and `cnsa2-mlkem1024-aes256gcm-01` forbid any [`VerifiedProfileException`], while
///   `mne2` requires a [`VerifiedProfileException`] bound to `(profile, profile_epoch, mne2,
///   ExceptionScope::EnvelopePayloadClass(payload_class))`,
/// - exact assurance-label agreement when `observed_assurance_label` is provided, and
/// - production stop-gate availability when `enforce_production_availability` is `true`.
///
/// # Errors
///
/// Returns [`CryptoPolicyError`] on any policy or availability refusal.
#[expect(
    clippy::too_many_arguments,
    reason = "Explicit policy inputs avoid hidden ambient defaults on a security decision boundary"
)]
pub fn validate_envelope_policy(
    profile: CryptoProfile,
    suite: EnvelopeSuite,
    payload_class: PayloadClass,
    profile_epoch: u64,
    selection: Option<&VerifiedProfileSelection>,
    exception: Option<&VerifiedProfileException>,
    expected_trust_root: Option<&GovernanceTrustRootBinding>,
    observed_assurance_label: Option<AssuranceLabel>,
    enforce_production_availability: bool,
) -> Result<PolicyDecision, CryptoPolicyError> {
    check_selection_ref(profile, profile_epoch, selection, expected_trust_root)?;
    if let Some(verified_exception) = exception {
        check_trust_root_binding(verified_exception.trust_root(), expected_trust_root)?;
    }

    if payload_class.is_protected() && suite != EnvelopeSuite::Mne3X25519MlKem768Hqc3 {
        return Err(CryptoPolicyError::ProtectedClassRequiresMne3 {
            payload_class,
            suite,
        });
    }

    if suite.profile() != profile {
        return Err(CryptoPolicyError::SuiteNotAdmittedByProfile {
            profile,
            suite: suite.as_suite_id(),
        });
    }

    let expected_label = match suite {
        EnvelopeSuite::Mne3X25519MlKem768Hqc3 => {
            if exception.is_some() {
                return Err(CryptoPolicyError::ExceptionForbiddenForSuite {
                    suite: suite.as_suite_id(),
                });
            }
            AssuranceLabel::FullDiversity
        }
        EnvelopeSuite::Mne2X25519MlKem768 => {
            let Some(verified_exception) = exception else {
                return Err(CryptoPolicyError::ExceptionRequiredForReducedSuite {
                    suite: suite.as_suite_id(),
                });
            };
            if verified_exception.profile() != profile
                || verified_exception.profile_epoch() != profile_epoch
                || verified_exception.suite() != suite.as_suite_id()
                || verified_exception.scope() != ExceptionScope::EnvelopePayloadClass(payload_class)
            {
                return Err(CryptoPolicyError::ExceptionScopeMismatch {
                    suite: suite.as_suite_id(),
                });
            }
            AssuranceLabel::ReducedDiversity
        }
        EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm => {
            if exception.is_some() {
                return Err(CryptoPolicyError::ExceptionForbiddenForSuite {
                    suite: suite.as_suite_id(),
                });
            }
            AssuranceLabel::CnsaSingleFamily
        }
    };

    if let Some(observed) = observed_assurance_label
        && observed != expected_label
    {
        return Err(CryptoPolicyError::AssuranceLabelMismatch {
            expected: expected_label,
            observed,
        });
    }

    if enforce_production_availability
        && let SuiteAvailability::Unavailable(limitation) =
            suite.as_suite_id().production_availability()
    {
        return Err(CryptoPolicyError::SuiteUnavailable(limitation));
    }

    Ok(PolicyDecision {
        profile,
        suite: suite.as_suite_id(),
        assurance_label: expected_label,
        crypto_reduced_family_diversity: false,
    })
}

/// Evaluate the closed co-signature policy matrix for `(profile, suite, domain)`.
///
/// Enforces:
/// - `selection` is `None` only for `hybrid-defense-in-depth` at genesis `profile_epoch == 0`,
///   and any supplied [`VerifiedProfileSelection`] or [`VerifiedProfileException`] matches the
///   caller's configured `expected_trust_root`,
/// - any supplied [`VerifiedProfileSelection`] matches `(profile, profile_epoch)`,
/// - strict profile-to-suite binding (zero cross-profile mixing),
/// - `mns3` and both `cnsa2-*` suites forbid any [`VerifiedProfileException`], while `mns2`
///   requires a [`VerifiedProfileException`] bound to `(profile, profile_epoch, mns2,
///   ExceptionScope::SignatureDomain(domain))`,
/// - `cnsa2-mldsa87-slh256s-01` is admitted only in the long-lived governance/evidence/anchor
///   domains admitted by [`SignatureDomain::admits_cnsa_hash_hedged`] (`trust-root-update`,
///   `evidence`, `execution-exception`, `custody-authority-registration`, `freshness-anchor`,
///   the seven policy governance/audit domains, and the six patch governance/audit domains),
/// - exact assurance-label agreement when `observed_assurance_label` is provided, and
/// - `reduced-family-diversity` warning/telemetry on long-lived `cnsa-2.0` governance domains.
///
/// # Errors
///
/// Returns [`CryptoPolicyError`] on any policy refusal.
#[expect(
    clippy::too_many_arguments,
    reason = "Explicit policy inputs avoid hidden ambient defaults on a security decision boundary"
)]
pub fn validate_signature_policy(
    profile: CryptoProfile,
    suite: SignatureSuite,
    domain: SignatureDomain,
    profile_epoch: u64,
    selection: Option<&VerifiedProfileSelection>,
    exception: Option<&VerifiedProfileException>,
    expected_trust_root: Option<&GovernanceTrustRootBinding>,
    observed_assurance_label: Option<AssuranceLabel>,
) -> Result<PolicyDecision, CryptoPolicyError> {
    check_selection_ref(profile, profile_epoch, selection, expected_trust_root)?;
    if let Some(verified_exception) = exception {
        check_trust_root_binding(verified_exception.trust_root(), expected_trust_root)?;
    }

    if suite.profile() != profile {
        return Err(CryptoPolicyError::SuiteNotAdmittedByProfile {
            profile,
            suite: suite.as_suite_id(),
        });
    }

    let expected_label = match suite {
        SignatureSuite::Mns3Ed25519MlDsa65Slh192s => {
            if exception.is_some() {
                return Err(CryptoPolicyError::ExceptionForbiddenForSuite {
                    suite: suite.as_suite_id(),
                });
            }
            AssuranceLabel::FullDiversity
        }
        SignatureSuite::Mns2Ed25519MlDsa65 => {
            let Some(verified_exception) = exception else {
                return Err(CryptoPolicyError::ExceptionRequiredForReducedSuite {
                    suite: suite.as_suite_id(),
                });
            };
            if verified_exception.profile() != profile
                || verified_exception.profile_epoch() != profile_epoch
                || verified_exception.suite() != suite.as_suite_id()
                || verified_exception.scope() != ExceptionScope::SignatureDomain(domain)
            {
                return Err(CryptoPolicyError::ExceptionScopeMismatch {
                    suite: suite.as_suite_id(),
                });
            }
            AssuranceLabel::ReducedDiversity
        }
        SignatureSuite::Cnsa2MlDsa87 => {
            if exception.is_some() {
                return Err(CryptoPolicyError::ExceptionForbiddenForSuite {
                    suite: suite.as_suite_id(),
                });
            }
            AssuranceLabel::CnsaSingleFamily
        }
        SignatureSuite::Cnsa2MlDsa87Slh256s => {
            if exception.is_some() {
                return Err(CryptoPolicyError::ExceptionForbiddenForSuite {
                    suite: suite.as_suite_id(),
                });
            }
            if !domain.admits_cnsa_hash_hedged() {
                return Err(CryptoPolicyError::CnsaHashHedgedDomainNotAdmitted { domain });
            }
            AssuranceLabel::CnsaHashHedged
        }
    };

    if let Some(observed) = observed_assurance_label
        && observed != expected_label
    {
        return Err(CryptoPolicyError::AssuranceLabelMismatch {
            expected: expected_label,
            observed,
        });
    }

    let crypto_reduced_family_diversity =
        profile == CryptoProfile::Cnsa2_0 && domain.is_long_lived_governance_domain();

    Ok(PolicyDecision {
        profile,
        suite: suite.as_suite_id(),
        assurance_label: expected_label,
        crypto_reduced_family_diversity,
    })
}

/// Ordered preference list of admitted suites for `(profile, category)` from strongest to weakest.
#[must_use]
pub const fn preferred_suites(
    profile: CryptoProfile,
    category: SuiteCategory,
) -> &'static [SuiteId] {
    match (profile, category) {
        (CryptoProfile::HybridDefenseInDepth, SuiteCategory::Tls) => &[SuiteId::TlsX25519MlKem768],
        (CryptoProfile::HybridDefenseInDepth, SuiteCategory::Envelope) => {
            &[SuiteId::Mne3X25519MlKem768Hqc3, SuiteId::Mne2X25519MlKem768]
        }
        (CryptoProfile::HybridDefenseInDepth, SuiteCategory::Signature) => &[
            SuiteId::Mns3Ed25519MlDsa65Slh192s,
            SuiteId::Mns2Ed25519MlDsa65,
        ],
        (CryptoProfile::HybridDefenseInDepth, SuiteCategory::ReleaseSignature) => &[],
        (CryptoProfile::Cnsa2_0, SuiteCategory::Tls) => &[SuiteId::Cnsa2TlsDraft06],
        (CryptoProfile::Cnsa2_0, SuiteCategory::Envelope) => &[SuiteId::Cnsa2MlKem1024Aes256Gcm],
        (CryptoProfile::Cnsa2_0, SuiteCategory::Signature) => {
            &[SuiteId::Cnsa2MlDsa87Slh256s, SuiteId::Cnsa2MlDsa87]
        }
        (CryptoProfile::Cnsa2_0, SuiteCategory::ReleaseSignature) => {
            &[SuiteId::Cnsa2ReleaseLmsSha256M32H20W8]
        }
    }
}

/// Advisory negotiation result returned by [`negotiate_suite`].
///
/// Wrapping the candidate [`SuiteId`] in a distinct newtype prevents callers from mistaking
/// negotiation output for a policy-approved selection. Callers MUST still run
/// [`validate_envelope_policy`] or [`validate_signature_policy`] against the exact payload class
/// or signature domain (and active profile epoch) before using the suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AdvisoryNegotiatedSuite {
    suite: SuiteId,
}

impl AdvisoryNegotiatedSuite {
    /// Returns the negotiated candidate [`SuiteId`] for downstream policy validation or display.
    #[must_use]
    pub const fn suite(self) -> SuiteId {
        self.suite
    }
}

const fn exception_scope_matches_category(scope: ExceptionScope, category: SuiteCategory) -> bool {
    matches!(
        (category, scope),
        (
            SuiteCategory::Envelope,
            ExceptionScope::EnvelopePayloadClass(PayloadClass::Unprotected)
        ) | (SuiteCategory::Signature, ExceptionScope::SignatureDomain(_))
    )
}

/// Deterministically negotiate the strongest common admitted suite for `(profile, category)`.
///
/// Cross-profile offers are ignored (never selected). Reduced exception-requiring suites (`mne2`
/// and `mns2`) are never negotiated unless `verified_exception` is `Some`, anchored to
/// `expected_trust_root`, explicitly bound to `(profile, candidate)`, and carries an
/// [`ExceptionScope`] compatible with `category` (for envelopes, only
/// [`PayloadClass::Unprotected`] is admissible; protected payload classes are never negotiable
/// onto a reduced suite). This prevents silent fallback from a stop-gated full-diversity suite
/// (`mne3`) to a reduced suite (`mne2`).
///
/// Returns [`AdvisoryNegotiatedSuite`] rather than a raw [`SuiteId`] so callers cannot mistake
/// negotiation output for a policy-approved selection. Callers MUST still run
/// [`validate_envelope_policy`] or [`validate_signature_policy`] against the exact payload class
/// or signature domain before using the negotiated suite.
///
/// When `enforce_production_availability` is `true`, a suite blocked by a stop-gate limitation is
/// never returned; if higher-priority common admitted suite(s) are blocked by stop-gates and no
/// authorized alternative matches, returns [`CryptoPolicyError::SuiteUnavailable`].
///
/// # Errors
///
/// Returns [`CryptoPolicyError::TrustRootBindingMismatch`] when a supplied `verified_exception`
/// does not match `expected_trust_root`, [`CryptoPolicyError::SuiteUnavailable`] when common
/// admitted suites are blocked by production stop-gates without an authorized alternative,
/// [`CryptoPolicyError::ExceptionScopeMismatch`] when a supplied exception does not match the
/// offered reduced suite or carries an incompatible scope,
/// [`CryptoPolicyError::ExceptionRequiredForReducedSuite`] when only a reduced suite is common and
/// no verified exception was supplied, or [`CryptoPolicyError::NoCommonSuite`] when no common
/// admitted suite exists.
pub fn negotiate_suite(
    profile: CryptoProfile,
    category: SuiteCategory,
    local_supported: &[SuiteId],
    peer_supported: &[SuiteId],
    enforce_production_availability: bool,
    verified_exception: Option<&VerifiedProfileException>,
    expected_trust_root: Option<&GovernanceTrustRootBinding>,
) -> Result<AdvisoryNegotiatedSuite, CryptoPolicyError> {
    if let Some(exc) = verified_exception {
        check_trust_root_binding(exc.trust_root(), expected_trust_root)?;
    }
    let mut blocked_limitation: Option<StopGateLimitation> = None;
    let mut exception_required_suite: Option<SuiteId> = None;
    let mut exception_mismatch_suite: Option<SuiteId> = None;

    for &candidate in preferred_suites(profile, category) {
        if local_supported.contains(&candidate) && peer_supported.contains(&candidate) {
            if candidate.requires_exception() {
                match verified_exception {
                    None => {
                        if exception_required_suite.is_none() {
                            exception_required_suite = Some(candidate);
                        }
                        continue;
                    }
                    Some(exc)
                        if exc.profile() != profile
                            || exc.suite() != candidate
                            || !exception_scope_matches_category(exc.scope(), category) =>
                    {
                        if exception_mismatch_suite.is_none() {
                            exception_mismatch_suite = Some(candidate);
                        }
                        continue;
                    }
                    Some(_) => {}
                }
            }
            if enforce_production_availability
                && let SuiteAvailability::Unavailable(limitation) =
                    candidate.production_availability()
            {
                if blocked_limitation.is_none() {
                    blocked_limitation = Some(limitation);
                }
                continue;
            }
            return Ok(AdvisoryNegotiatedSuite { suite: candidate });
        }
    }

    if let Some(limitation) = blocked_limitation {
        return Err(CryptoPolicyError::SuiteUnavailable(limitation));
    }

    if let Some(suite) = exception_mismatch_suite {
        return Err(CryptoPolicyError::ExceptionScopeMismatch { suite });
    }

    if let Some(suite) = exception_required_suite {
        return Err(CryptoPolicyError::ExceptionRequiredForReducedSuite { suite });
    }

    Err(CryptoPolicyError::NoCommonSuite { profile, category })
}

/// Kani bounded model-checking proofs and symbolic governance witness constructors.
#[cfg(kani)]
pub mod kani_proofs {
    use super::*;

    /// Kani-only symbolic [`GovernanceTrustRootBinding`] constructor for bounded model-checking
    /// proofs.
    #[must_use]
    pub const fn symbolic_trust_root_binding(
        keyset_digest: Sha512Digest,
        root_epoch: u64,
    ) -> GovernanceTrustRootBinding {
        GovernanceTrustRootBinding::from_configured(keyset_digest, root_epoch)
    }

    /// Kani-only symbolic [`VerifiedProfileSelection`] witness constructor for bounded
    /// model-checking proofs.
    #[must_use]
    pub const fn symbolic_profile_selection(
        digest: Sha512Digest,
        profile: CryptoProfile,
        profile_epoch: u64,
        trust_root: GovernanceTrustRootBinding,
    ) -> VerifiedProfileSelection {
        VerifiedProfileSelection::from_verified(digest, profile, profile_epoch, trust_root)
    }

    /// Kani-only symbolic [`VerifiedProfileException`] witness constructor for bounded
    /// model-checking proofs.
    #[must_use]
    pub const fn symbolic_profile_exception(
        digest: Sha512Digest,
        profile: CryptoProfile,
        profile_epoch: u64,
        suite: SuiteId,
        scope: ExceptionScope,
        trust_root: GovernanceTrustRootBinding,
    ) -> VerifiedProfileException {
        VerifiedProfileException::from_verified(
            digest,
            profile,
            profile_epoch,
            suite,
            scope,
            trust_root,
        )
    }

    #[kani::proof]
    #[kani::unwind(48)]
    #[kani::solver(cadical)]
    fn kani_suite_parse_roundtrip_and_profile_binding() {
        let idx: usize = kani::any();
        kani::assume(idx < SuiteId::ALL.len());
        let suite = SuiteId::ALL[idx];
        assert_eq!(SuiteId::parse(suite.as_str()), Some(suite));
        assert!(!suite.component_algorithms().is_empty());

        let profile = suite.profile();
        assert_eq!(CryptoProfile::parse(profile.as_str()), Some(profile));
        let other_profile = match profile {
            CryptoProfile::HybridDefenseInDepth => CryptoProfile::Cnsa2_0,
            CryptoProfile::Cnsa2_0 => CryptoProfile::HybridDefenseInDepth,
        };
        let preferred_own = preferred_suites(profile, suite.category());
        let preferred_other = preferred_suites(other_profile, suite.category());
        assert!(preferred_own.contains(&suite));
        assert!(!preferred_other.contains(&suite));

        kani::cover!(profile == CryptoProfile::HybridDefenseInDepth);
        kani::cover!(profile == CryptoProfile::Cnsa2_0);
        kani::cover!(suite.production_availability().is_available());
        kani::cover!(!suite.production_availability().is_available());
    }

    #[kani::proof]
    #[kani::unwind(10)]
    #[kani::solver(cadical)]
    fn kani_protected_class_never_accepts_non_mne3_or_exception() {
        let class_idx: usize = kani::any();
        kani::assume(class_idx < 6);
        let protected_classes = [
            PayloadClass::EscrowSecret,
            PayloadClass::SealedResourceValue,
            PayloadClass::BundleAtRest,
            PayloadClass::Backup,
            PayloadClass::EvidenceWithPii,
            PayloadClass::PlanWithSealedRefs,
        ];
        let payload_class = protected_classes[class_idx];

        let profile = if kani::any() {
            CryptoProfile::HybridDefenseInDepth
        } else {
            CryptoProfile::Cnsa2_0
        };
        let suite_idx: usize = kani::any();
        kani::assume(suite_idx < EnvelopeSuite::ALL.len());
        let suite = EnvelopeSuite::ALL[suite_idx];

        let epoch: u64 = if kani::any() { 0 } else { 1 };
        let trusted_root = symbolic_trust_root_binding(Sha512Digest::from_bytes([0xAA; 64]), 1);
        let rogue_root = symbolic_trust_root_binding(Sha512Digest::from_bytes([0xBB; 64]), 1);
        let witness_root = if kani::any() {
            trusted_root
        } else {
            rogue_root
        };
        let sel_witness = symbolic_profile_selection(
            Sha512Digest::from_bytes([0x11; 64]),
            profile,
            epoch,
            witness_root,
        );
        let exc_witness = symbolic_profile_exception(
            Sha512Digest::from_bytes([0x22; 64]),
            profile,
            epoch,
            suite.as_suite_id(),
            ExceptionScope::EnvelopePayloadClass(payload_class),
            witness_root,
        );
        let selection_ref = if kani::any() {
            Some(&sel_witness)
        } else {
            None
        };
        let exception_ref = if kani::any() {
            Some(&exc_witness)
        } else {
            None
        };
        let enforce_prod: bool = kani::any();

        let res = validate_envelope_policy(
            profile,
            suite,
            payload_class,
            epoch,
            selection_ref,
            exception_ref,
            Some(&trusted_root),
            None,
            enforce_prod,
        );

        if let Ok(decision) = res {
            assert_eq!(profile, CryptoProfile::HybridDefenseInDepth);
            assert_eq!(suite, EnvelopeSuite::Mne3X25519MlKem768Hqc3);
            assert_eq!(decision.suite, SuiteId::Mne3X25519MlKem768Hqc3);
            assert_eq!(decision.assurance_label, AssuranceLabel::FullDiversity);
            assert!(exception_ref.is_none());
            if let Some(sel) = selection_ref {
                assert_eq!(sel.trust_root(), trusted_root);
            }
            assert!(!enforce_prod);
        }

        kani::cover!(res.is_ok());
        kani::cover!(matches!(
            res,
            Err(CryptoPolicyError::ProtectedClassRequiresMne3 { .. })
        ));
        kani::cover!(matches!(
            res,
            Err(CryptoPolicyError::SuiteUnavailable(
                StopGateLimitation::ProtectedClassHqc
            ))
        ));
        kani::cover!(matches!(
            res,
            Err(CryptoPolicyError::ExceptionForbiddenForSuite { .. })
        ));
        kani::cover!(matches!(
            res,
            Err(CryptoPolicyError::TrustRootBindingMismatch)
        ));
    }

    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    fn kani_negotiate_never_selects_reduced_suite_without_verified_exception() {
        let profile = if kani::any() {
            CryptoProfile::HybridDefenseInDepth
        } else {
            CryptoProfile::Cnsa2_0
        };
        let cat_idx: usize = kani::any();
        kani::assume(cat_idx < SuiteCategory::ALL.len());
        let category = SuiteCategory::ALL[cat_idx];

        let enforce_prod: bool = kani::any();
        let has_exc: bool = kani::any();
        let exc_suite = if kani::any() {
            SuiteId::Mne2X25519MlKem768
        } else {
            SuiteId::Mns2Ed25519MlDsa65
        };
        let scope_idx: u8 = kani::any();
        kani::assume(scope_idx < 3);
        let exc_scope = match scope_idx {
            0 => ExceptionScope::EnvelopePayloadClass(PayloadClass::Unprotected),
            1 => ExceptionScope::EnvelopePayloadClass(PayloadClass::EscrowSecret),
            _ => ExceptionScope::SignatureDomain(SignatureDomain::Delivery),
        };
        let trusted_root = symbolic_trust_root_binding(Sha512Digest::from_bytes([0xCC; 64]), 1);
        let rogue_root = symbolic_trust_root_binding(Sha512Digest::from_bytes([0xDD; 64]), 1);
        let witness_root = if kani::any() {
            trusted_root
        } else {
            rogue_root
        };
        let exc_witness = symbolic_profile_exception(
            Sha512Digest::from_bytes([0x55; 64]),
            CryptoProfile::HybridDefenseInDepth,
            0,
            exc_suite,
            exc_scope,
            witness_root,
        );
        let exc_opt = if has_exc { Some(&exc_witness) } else { None };

        // Materialize bounded stack slices (every preferred_suites slice has len <= 2) to cover
        // symmetric and asymmetric local/peer offers without symbolic static fat-pointer blowup.
        let offered = preferred_suites(profile, category);
        let mut local_buf = [SuiteId::Mne3X25519MlKem768Hqc3; 2];
        let mut peer_buf = [SuiteId::Mne3X25519MlKem768Hqc3; 2];
        let mut local_len = 0usize;
        let mut peer_len = 0usize;
        for &suite in offered {
            if kani::any() {
                local_buf[local_len] = suite;
                local_len += 1;
            }
            if kani::any() {
                peer_buf[peer_len] = suite;
                peer_len += 1;
            }
        }
        let res = negotiate_suite(
            profile,
            category,
            &local_buf[..local_len],
            &peer_buf[..peer_len],
            enforce_prod,
            exc_opt,
            Some(&trusted_root),
        );

        if let Ok(advisory) = res {
            let selected = advisory.suite();
            assert_eq!(selected.profile(), profile);
            assert_eq!(selected.category(), category);
            assert!(local_buf[..local_len].contains(&selected));
            assert!(peer_buf[..peer_len].contains(&selected));
            if enforce_prod {
                assert!(selected.production_availability().is_available());
            }
            if selected.requires_exception() {
                assert!(has_exc);
                assert_eq!(exc_witness.profile(), profile);
                assert_eq!(exc_witness.suite(), selected);
                assert_eq!(exc_witness.trust_root(), trusted_root);
                assert!(exception_scope_matches_category(
                    exc_witness.scope(),
                    category
                ));
            }
        }

        kani::cover!(matches!(res, Ok(s) if s.suite().requires_exception()));
        kani::cover!(matches!(
            res,
            Err(CryptoPolicyError::SuiteUnavailable(
                StopGateLimitation::ProtectedClassHqc
            ))
        ));
        kani::cover!(matches!(
            res,
            Err(CryptoPolicyError::ExceptionScopeMismatch { .. })
        ));
        kani::cover!(matches!(
            res,
            Err(CryptoPolicyError::ExceptionRequiredForReducedSuite { .. })
        ));
        kani::cover!(matches!(
            res,
            Err(CryptoPolicyError::TrustRootBindingMismatch)
        ));
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    #[test]
    fn profiles_categories_suites_domains_and_labels_roundtrip_strictly() {
        for profile in CryptoProfile::ALL {
            assert_eq!(CryptoProfile::parse(profile.as_str()), Some(profile));
            assert_eq!(format!("{profile}"), profile.as_str());
        }
        assert_eq!(CryptoProfile::parse("unknown"), None);

        for cat in SuiteCategory::ALL {
            assert_eq!(SuiteCategory::parse(cat.as_str()), Some(cat));
            assert_eq!(format!("{cat}"), cat.as_str());
        }
        assert_eq!(SuiteCategory::parse("unknown"), None);

        assert_eq!(SuiteId::ALL.len(), 10);
        for suite in SuiteId::ALL {
            assert_eq!(SuiteId::parse(suite.as_str()), Some(suite));
            assert_eq!(format!("{suite}"), suite.as_str());
            assert!(!suite.component_algorithms().is_empty());
            assert!(preferred_suites(suite.profile(), suite.category()).contains(&suite));
            let expected_exc = matches!(
                suite,
                SuiteId::Mne2X25519MlKem768 | SuiteId::Mns2Ed25519MlDsa65
            );
            assert_eq!(suite.requires_exception(), expected_exc);
            let label = suite.assurance_label();
            assert_eq!(AssuranceLabel::parse(label.as_str()), Some(label));
        }
        assert_eq!(
            SuiteId::TlsX25519MlKem768.assurance_label(),
            AssuranceLabel::FullDiversity
        );
        assert_eq!(
            SuiteId::Mne3X25519MlKem768Hqc3.assurance_label(),
            AssuranceLabel::FullDiversity
        );
        assert_eq!(
            SuiteId::Mne2X25519MlKem768.assurance_label(),
            AssuranceLabel::ReducedDiversity
        );
        assert_eq!(
            SuiteId::Mns3Ed25519MlDsa65Slh192s.assurance_label(),
            AssuranceLabel::FullDiversity
        );
        assert_eq!(
            SuiteId::Mns2Ed25519MlDsa65.assurance_label(),
            AssuranceLabel::ReducedDiversity
        );
        assert_eq!(
            SuiteId::Cnsa2TlsDraft06.assurance_label(),
            AssuranceLabel::CnsaSingleFamily
        );
        assert_eq!(
            SuiteId::Cnsa2MlKem1024Aes256Gcm.assurance_label(),
            AssuranceLabel::CnsaSingleFamily
        );
        assert_eq!(
            SuiteId::Cnsa2MlDsa87.assurance_label(),
            AssuranceLabel::CnsaSingleFamily
        );
        assert_eq!(
            SuiteId::Cnsa2MlDsa87Slh256s.assurance_label(),
            AssuranceLabel::CnsaHashHedged
        );
        assert_eq!(
            SuiteId::Cnsa2ReleaseLmsSha256M32H20W8.assurance_label(),
            AssuranceLabel::CnsaSingleFamily
        );
        assert_eq!(SuiteId::parse("legacy-hqc-192"), None);
        assert_eq!(
            SuiteId::Mne3X25519MlKem768Hqc3.as_str(),
            "mne3-x25519-mlkem768-hqc3-r20261012-01"
        );
        assert_eq!(
            SuiteId::TlsX25519MlKem768.component_algorithms(),
            &["x25519", "ml-kem-768"]
        );
        assert_eq!(
            SuiteId::Mne3X25519MlKem768Hqc3.component_algorithms(),
            &["x25519", "ml-kem-768", "hqc-3-r20261012"]
        );
        assert_eq!(
            SuiteId::Mne2X25519MlKem768.component_algorithms(),
            &["x25519", "ml-kem-768"]
        );
        assert_eq!(
            SuiteId::Mns3Ed25519MlDsa65Slh192s.component_algorithms(),
            &["ed25519", "ml-dsa-65", "slh-dsa-sha2-192s"]
        );
        assert_eq!(
            SuiteId::Mns2Ed25519MlDsa65.component_algorithms(),
            &["ed25519", "ml-dsa-65"]
        );
        assert_eq!(
            SuiteId::Cnsa2TlsDraft06.component_algorithms(),
            &["ml-kem-1024"]
        );
        assert_eq!(
            SuiteId::Cnsa2MlKem1024Aes256Gcm.component_algorithms(),
            &["ml-kem-1024"]
        );
        assert_eq!(SuiteId::Cnsa2MlDsa87.component_algorithms(), &["ml-dsa-87"]);
        assert_eq!(
            SuiteId::Cnsa2MlDsa87Slh256s.component_algorithms(),
            &["ml-dsa-87", "slh-dsa-sha2-256s"]
        );
        assert_eq!(
            SuiteId::Cnsa2ReleaseLmsSha256M32H20W8.component_algorithms(),
            &["lms-sha256-m32-h20-w8"]
        );

        for env in EnvelopeSuite::ALL {
            assert_eq!(EnvelopeSuite::parse(env.as_str()), Some(env));
            assert_eq!(format!("{env}"), env.as_str());
            assert_eq!(env.as_suite_id().as_envelope_suite(), Some(env));
            assert_eq!(env.as_suite_id().as_signature_suite(), None);
            assert_eq!(env.profile(), env.as_suite_id().profile());
            assert_eq!(
                env.component_algorithms(),
                env.as_suite_id().component_algorithms()
            );
        }
        assert_eq!(
            EnvelopeSuite::parse("mns3-ed25519-mldsa65-slh192s-01"),
            None
        );

        for sig in SignatureSuite::ALL {
            assert_eq!(SignatureSuite::parse(sig.as_str()), Some(sig));
            assert_eq!(format!("{sig}"), sig.as_str());
            assert_eq!(sig.as_suite_id().as_signature_suite(), Some(sig));
            assert_eq!(sig.as_suite_id().as_envelope_suite(), None);
            assert_eq!(sig.profile(), sig.as_suite_id().profile());
            assert_eq!(
                sig.component_algorithms(),
                sig.as_suite_id().component_algorithms()
            );
        }
        assert_eq!(SignatureSuite::parse("mne2-x25519-mlkem768-01"), None);

        for domain in SignatureDomain::ALL {
            assert_eq!(SignatureDomain::parse(domain.as_str()), Some(domain));
            assert_eq!(format!("{domain}"), domain.as_str());
            assert_eq!(
                domain.context_string(),
                format!("munio/01/{}", domain.as_str())
            );
            assert!(domain.context_string().len() <= MAX_SIGNATURE_CONTEXT_BYTES);
        }
        assert_eq!(SignatureDomain::parse("unknown"), None);

        for label in AssuranceLabel::ALL {
            assert_eq!(AssuranceLabel::parse(label.as_str()), Some(label));
            assert_eq!(format!("{label}"), label.as_str());
        }
        assert_eq!(AssuranceLabel::parse("unknown"), None);

        // Availability & stop-gates.
        assert_eq!(
            SuiteId::Mne3X25519MlKem768Hqc3.production_availability(),
            SuiteAvailability::Unavailable(StopGateLimitation::ProtectedClassHqc)
        );
        assert_eq!(
            SuiteId::Cnsa2TlsDraft06.production_availability(),
            SuiteAvailability::Unavailable(StopGateLimitation::Cnsa2TlsDraft)
        );
        assert_eq!(
            SuiteId::Cnsa2ReleaseLmsSha256M32H20W8.production_availability(),
            SuiteAvailability::Unavailable(StopGateLimitation::Cnsa2ReleaseLms)
        );
        assert!(
            SuiteId::TlsX25519MlKem768
                .production_availability()
                .is_available()
        );
        assert_eq!(
            SuiteId::TlsX25519MlKem768
                .production_availability()
                .limitation(),
            None
        );
        for (lim, expected_code) in [
            (
                StopGateLimitation::ProtectedClassHqc,
                "LIM-PROTECTED-CLASS-HQC",
            ),
            (StopGateLimitation::Cnsa2TlsDraft, "LIM-CNSA2-TLS-DRAFT"),
            (StopGateLimitation::Cnsa2ReleaseLms, "LIM-CNSA2-RELEASE-LMS"),
        ] {
            assert_eq!(lim.as_str(), expected_code);
            assert_eq!(format!("{lim}"), expected_code);
            assert_eq!(lim.error_code(), CRYPTO_PROFILE_UNAVAILABLE_CODE);
            assert_eq!(lim.exit_code(), MunioExitCode::CryptoProfileUnavailable);
            assert_eq!(SuiteAvailability::Unavailable(lim).limitation(), Some(lim));
            assert!(!SuiteAvailability::Unavailable(lim).is_available());
        }
    }

    #[test]
    fn envelope_policy_enforces_profile_protected_class_selection_exception_and_stop_gate() {
        let trusted_root =
            GovernanceTrustRootBinding::from_configured(Sha512Digest::from_bytes([0xAA; 64]), 1);
        let rogue_digest_root =
            GovernanceTrustRootBinding::from_configured(Sha512Digest::from_bytes([0xBB; 64]), 1);
        let rogue_epoch_root =
            GovernanceTrustRootBinding::from_configured(Sha512Digest::from_bytes([0xAA; 64]), 2);
        assert_eq!(
            trusted_root.keyset_digest(),
            &Sha512Digest::from_bytes([0xAA; 64])
        );
        assert_eq!(trusted_root.root_epoch(), 1);

        let sel_cnsa_e1 = VerifiedProfileSelection::from_verified(
            Sha512Digest::from_bytes([0x11; 64]),
            CryptoProfile::Cnsa2_0,
            1,
            trusted_root,
        );
        assert_eq!(sel_cnsa_e1.digest(), &Sha512Digest::from_bytes([0x11; 64]));
        assert_eq!(sel_cnsa_e1.profile(), CryptoProfile::Cnsa2_0);
        assert_eq!(sel_cnsa_e1.profile_epoch(), 1);
        assert_eq!(sel_cnsa_e1.trust_root(), trusted_root);

        let exc_mne2_e0 = VerifiedProfileException::from_verified(
            Sha512Digest::from_bytes([0x22; 64]),
            CryptoProfile::HybridDefenseInDepth,
            0,
            SuiteId::Mne2X25519MlKem768,
            ExceptionScope::EnvelopePayloadClass(PayloadClass::Unprotected),
            trusted_root,
        );
        assert_eq!(exc_mne2_e0.digest(), &Sha512Digest::from_bytes([0x22; 64]));
        assert_eq!(exc_mne2_e0.profile(), CryptoProfile::HybridDefenseInDepth);
        assert_eq!(exc_mne2_e0.profile_epoch(), 0);
        assert_eq!(exc_mne2_e0.suite(), SuiteId::Mne2X25519MlKem768);
        assert_eq!(
            exc_mne2_e0.scope(),
            ExceptionScope::EnvelopePayloadClass(PayloadClass::Unprotected)
        );
        assert_eq!(exc_mne2_e0.trust_root(), trusted_root);

        // Genesis default hybrid + mne3 (when stop-gate enforcement is off, e.g. test backend).
        let ok_mne3 = validate_envelope_policy(
            CryptoProfile::HybridDefenseInDepth,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            PayloadClass::EscrowSecret,
            0,
            None,
            None,
            None,
            Some(AssuranceLabel::FullDiversity),
            false,
        );
        assert_eq!(
            ok_mne3,
            Ok(PolicyDecision {
                profile: CryptoProfile::HybridDefenseInDepth,
                suite: SuiteId::Mne3X25519MlKem768Hqc3,
                assurance_label: AssuranceLabel::FullDiversity,
                crypto_reduced_family_diversity: false,
            })
        );
        if let Ok(dec) = ok_mne3 {
            assert_eq!(dec.warning(), None);
        }

        // Production stop-gate blocks mne3.
        assert_eq!(
            validate_envelope_policy(
                CryptoProfile::HybridDefenseInDepth,
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                PayloadClass::EscrowSecret,
                0,
                None,
                None,
                None,
                None,
                true,
            ),
            Err(CryptoPolicyError::SuiteUnavailable(
                StopGateLimitation::ProtectedClassHqc
            ))
        );

        // Non-genesis hybrid requires selection_ref; mismatched selection scope fails closed.
        assert_eq!(
            validate_envelope_policy(
                CryptoProfile::HybridDefenseInDepth,
                EnvelopeSuite::Mne2X25519MlKem768,
                PayloadClass::Unprotected,
                1,
                None,
                Some(&exc_mne2_e0),
                Some(&trusted_root),
                None,
                true,
            ),
            Err(CryptoPolicyError::SelectionRefRequired {
                profile: CryptoProfile::HybridDefenseInDepth,
                profile_epoch: 1,
            })
        );
        assert_eq!(
            validate_envelope_policy(
                CryptoProfile::HybridDefenseInDepth,
                EnvelopeSuite::Mne2X25519MlKem768,
                PayloadClass::Unprotected,
                1,
                Some(&sel_cnsa_e1),
                Some(&exc_mne2_e0),
                Some(&trusted_root),
                None,
                true,
            ),
            Err(CryptoPolicyError::SelectionScopeMismatch {
                expected_profile: CryptoProfile::HybridDefenseInDepth,
                expected_epoch: 1,
                verified_profile: CryptoProfile::Cnsa2_0,
                verified_epoch: 1,
            })
        );
        let sel_cnsa_e2 = VerifiedProfileSelection::from_verified(
            Sha512Digest::from_bytes([0x12; 64]),
            CryptoProfile::Cnsa2_0,
            2,
            trusted_root,
        );
        assert_eq!(
            validate_envelope_policy(
                CryptoProfile::Cnsa2_0,
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                PayloadClass::Unprotected,
                1,
                Some(&sel_cnsa_e2),
                None,
                Some(&trusted_root),
                None,
                true,
            ),
            Err(CryptoPolicyError::SelectionScopeMismatch {
                expected_profile: CryptoProfile::Cnsa2_0,
                expected_epoch: 1,
                verified_profile: CryptoProfile::Cnsa2_0,
                verified_epoch: 2,
            })
        );

        // Selection or exception bound to an unanchored / rogue trust root fails closed.
        for bad_expected in [None, Some(&rogue_digest_root), Some(&rogue_epoch_root)] {
            assert_eq!(
                validate_envelope_policy(
                    CryptoProfile::Cnsa2_0,
                    EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                    PayloadClass::Unprotected,
                    1,
                    Some(&sel_cnsa_e1),
                    None,
                    bad_expected,
                    None,
                    true,
                ),
                Err(CryptoPolicyError::TrustRootBindingMismatch)
            );
            assert_eq!(
                validate_envelope_policy(
                    CryptoProfile::HybridDefenseInDepth,
                    EnvelopeSuite::Mne2X25519MlKem768,
                    PayloadClass::Unprotected,
                    0,
                    None,
                    Some(&exc_mne2_e0),
                    bad_expected,
                    None,
                    true,
                ),
                Err(CryptoPolicyError::TrustRootBindingMismatch)
            );
        }

        // Protected classes NEVER accept mne2 or cnsa2, even with an exception_ref.
        for class in [
            PayloadClass::EscrowSecret,
            PayloadClass::SealedResourceValue,
            PayloadClass::BundleAtRest,
            PayloadClass::Backup,
            PayloadClass::EvidenceWithPii,
            PayloadClass::PlanWithSealedRefs,
        ] {
            assert_eq!(
                validate_envelope_policy(
                    CryptoProfile::HybridDefenseInDepth,
                    EnvelopeSuite::Mne2X25519MlKem768,
                    class,
                    0,
                    None,
                    Some(&exc_mne2_e0),
                    Some(&trusted_root),
                    None,
                    false,
                ),
                Err(CryptoPolicyError::ProtectedClassRequiresMne3 {
                    payload_class: class,
                    suite: EnvelopeSuite::Mne2X25519MlKem768,
                })
            );
            assert_eq!(
                validate_envelope_policy(
                    CryptoProfile::Cnsa2_0,
                    EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                    class,
                    1,
                    Some(&sel_cnsa_e1),
                    None,
                    Some(&trusted_root),
                    None,
                    false,
                ),
                Err(CryptoPolicyError::ProtectedClassRequiresMne3 {
                    payload_class: class,
                    suite: EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                })
            );
        }

        // mne2 requires exception_ref on unprotected class; mismatched exception scope fails closed.
        assert_eq!(
            validate_envelope_policy(
                CryptoProfile::HybridDefenseInDepth,
                EnvelopeSuite::Mne2X25519MlKem768,
                PayloadClass::Unprotected,
                0,
                None,
                None,
                Some(&trusted_root),
                None,
                true,
            ),
            Err(CryptoPolicyError::ExceptionRequiredForReducedSuite {
                suite: SuiteId::Mne2X25519MlKem768,
            })
        );
        let exc_wrong_epoch = VerifiedProfileException::from_verified(
            Sha512Digest::from_bytes([0x23; 64]),
            CryptoProfile::HybridDefenseInDepth,
            1,
            SuiteId::Mne2X25519MlKem768,
            ExceptionScope::EnvelopePayloadClass(PayloadClass::Unprotected),
            trusted_root,
        );
        let exc_wrong_profile = VerifiedProfileException::from_verified(
            Sha512Digest::from_bytes([0x24; 64]),
            CryptoProfile::Cnsa2_0,
            0,
            SuiteId::Mne2X25519MlKem768,
            ExceptionScope::EnvelopePayloadClass(PayloadClass::Unprotected),
            trusted_root,
        );
        let exc_wrong_suite = VerifiedProfileException::from_verified(
            Sha512Digest::from_bytes([0x25; 64]),
            CryptoProfile::HybridDefenseInDepth,
            0,
            SuiteId::Mns2Ed25519MlDsa65,
            ExceptionScope::EnvelopePayloadClass(PayloadClass::Unprotected),
            trusted_root,
        );
        let exc_wrong_scope = VerifiedProfileException::from_verified(
            Sha512Digest::from_bytes([0x26; 64]),
            CryptoProfile::HybridDefenseInDepth,
            0,
            SuiteId::Mne2X25519MlKem768,
            ExceptionScope::SignatureDomain(SignatureDomain::Delivery),
            trusted_root,
        );
        for bad_exc in [
            &exc_wrong_epoch,
            &exc_wrong_profile,
            &exc_wrong_suite,
            &exc_wrong_scope,
        ] {
            assert_eq!(
                validate_envelope_policy(
                    CryptoProfile::HybridDefenseInDepth,
                    EnvelopeSuite::Mne2X25519MlKem768,
                    PayloadClass::Unprotected,
                    0,
                    None,
                    Some(bad_exc),
                    Some(&trusted_root),
                    Some(AssuranceLabel::ReducedDiversity),
                    true,
                ),
                Err(CryptoPolicyError::ExceptionScopeMismatch {
                    suite: SuiteId::Mne2X25519MlKem768,
                })
            );
        }
        assert_eq!(
            validate_envelope_policy(
                CryptoProfile::HybridDefenseInDepth,
                EnvelopeSuite::Mne2X25519MlKem768,
                PayloadClass::Unprotected,
                0,
                None,
                Some(&exc_mne2_e0),
                Some(&trusted_root),
                Some(AssuranceLabel::ReducedDiversity),
                true,
            ),
            Ok(PolicyDecision {
                profile: CryptoProfile::HybridDefenseInDepth,
                suite: SuiteId::Mne2X25519MlKem768,
                assurance_label: AssuranceLabel::ReducedDiversity,
                crypto_reduced_family_diversity: false,
            })
        );

        // mne3 forbids exception_ref.
        assert_eq!(
            validate_envelope_policy(
                CryptoProfile::HybridDefenseInDepth,
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                PayloadClass::Unprotected,
                0,
                None,
                Some(&exc_mne2_e0),
                Some(&trusted_root),
                None,
                false,
            ),
            Err(CryptoPolicyError::ExceptionForbiddenForSuite {
                suite: SuiteId::Mne3X25519MlKem768Hqc3,
            })
        );

        // Cross-profile mixing fails.
        assert_eq!(
            validate_envelope_policy(
                CryptoProfile::HybridDefenseInDepth,
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                PayloadClass::Unprotected,
                0,
                None,
                None,
                None,
                None,
                true,
            ),
            Err(CryptoPolicyError::SuiteNotAdmittedByProfile {
                profile: CryptoProfile::HybridDefenseInDepth,
                suite: SuiteId::Cnsa2MlKem1024Aes256Gcm,
            })
        );

        // CNSA 2.0 requires non-null selection_ref even at epoch 0, forbids exception_ref, and
        // refuses `full-diversity` label.
        assert_eq!(
            validate_envelope_policy(
                CryptoProfile::Cnsa2_0,
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                PayloadClass::Unprotected,
                0,
                None,
                None,
                Some(&trusted_root),
                None,
                true,
            ),
            Err(CryptoPolicyError::SelectionRefRequired {
                profile: CryptoProfile::Cnsa2_0,
                profile_epoch: 0,
            })
        );
        assert_eq!(
            validate_envelope_policy(
                CryptoProfile::Cnsa2_0,
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                PayloadClass::Unprotected,
                1,
                Some(&sel_cnsa_e1),
                Some(&exc_mne2_e0),
                Some(&trusted_root),
                None,
                true,
            ),
            Err(CryptoPolicyError::ExceptionForbiddenForSuite {
                suite: SuiteId::Cnsa2MlKem1024Aes256Gcm,
            })
        );
        assert_eq!(
            validate_envelope_policy(
                CryptoProfile::Cnsa2_0,
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                PayloadClass::Unprotected,
                1,
                Some(&sel_cnsa_e1),
                None,
                Some(&trusted_root),
                Some(AssuranceLabel::FullDiversity),
                true,
            ),
            Err(CryptoPolicyError::AssuranceLabelMismatch {
                expected: AssuranceLabel::CnsaSingleFamily,
                observed: AssuranceLabel::FullDiversity,
            })
        );
        assert_eq!(
            validate_envelope_policy(
                CryptoProfile::Cnsa2_0,
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                PayloadClass::Unprotected,
                1,
                Some(&sel_cnsa_e1),
                None,
                Some(&trusted_root),
                Some(AssuranceLabel::CnsaSingleFamily),
                true,
            ),
            Ok(PolicyDecision {
                profile: CryptoProfile::Cnsa2_0,
                suite: SuiteId::Cnsa2MlKem1024Aes256Gcm,
                assurance_label: AssuranceLabel::CnsaSingleFamily,
                crypto_reduced_family_diversity: false,
            })
        );
    }

    #[test]
    fn signature_policy_enforces_domain_hedge_exceptions_and_reduced_diversity_warning() {
        let trusted_root =
            GovernanceTrustRootBinding::from_configured(Sha512Digest::from_bytes([0xCC; 64]), 1);
        let rogue_root =
            GovernanceTrustRootBinding::from_configured(Sha512Digest::from_bytes([0xDD; 64]), 1);
        let sel_cnsa_e1 = VerifiedProfileSelection::from_verified(
            Sha512Digest::from_bytes([0x33; 64]),
            CryptoProfile::Cnsa2_0,
            1,
            trusted_root,
        );
        let exc_mns2_delivery = VerifiedProfileException::from_verified(
            Sha512Digest::from_bytes([0x44; 64]),
            CryptoProfile::HybridDefenseInDepth,
            0,
            SuiteId::Mns2Ed25519MlDsa65,
            ExceptionScope::SignatureDomain(SignatureDomain::Delivery),
            trusted_root,
        );

        // Hybrid mns3 genesis default.
        assert_eq!(
            validate_signature_policy(
                CryptoProfile::HybridDefenseInDepth,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                SignatureDomain::TrustRootUpdate,
                0,
                None,
                None,
                None,
                Some(AssuranceLabel::FullDiversity),
            ),
            Ok(PolicyDecision {
                profile: CryptoProfile::HybridDefenseInDepth,
                suite: SuiteId::Mns3Ed25519MlDsa65Slh192s,
                assurance_label: AssuranceLabel::FullDiversity,
                crypto_reduced_family_diversity: false,
            })
        );
        assert_eq!(
            validate_signature_policy(
                CryptoProfile::HybridDefenseInDepth,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                SignatureDomain::Delivery,
                0,
                None,
                Some(&exc_mns2_delivery),
                Some(&trusted_root),
                None,
            ),
            Err(CryptoPolicyError::ExceptionForbiddenForSuite {
                suite: SuiteId::Mns3Ed25519MlDsa65Slh192s,
            })
        );

        // Rogue trust root fails closed for both selection and exception witnesses.
        assert_eq!(
            validate_signature_policy(
                CryptoProfile::Cnsa2_0,
                SignatureSuite::Cnsa2MlDsa87,
                SignatureDomain::Delivery,
                1,
                Some(&sel_cnsa_e1),
                None,
                Some(&rogue_root),
                None,
            ),
            Err(CryptoPolicyError::TrustRootBindingMismatch)
        );
        assert_eq!(
            validate_signature_policy(
                CryptoProfile::HybridDefenseInDepth,
                SignatureSuite::Mns2Ed25519MlDsa65,
                SignatureDomain::Delivery,
                0,
                None,
                Some(&exc_mns2_delivery),
                Some(&rogue_root),
                None,
            ),
            Err(CryptoPolicyError::TrustRootBindingMismatch)
        );

        // Hybrid mns2 requires exception_ref bound to the exact domain/epoch/suite/profile.
        assert_eq!(
            validate_signature_policy(
                CryptoProfile::HybridDefenseInDepth,
                SignatureSuite::Mns2Ed25519MlDsa65,
                SignatureDomain::Delivery,
                0,
                None,
                None,
                Some(&trusted_root),
                None,
            ),
            Err(CryptoPolicyError::ExceptionRequiredForReducedSuite {
                suite: SuiteId::Mns2Ed25519MlDsa65,
            })
        );
        // Domain mismatch on exception fails closed.
        assert_eq!(
            validate_signature_policy(
                CryptoProfile::HybridDefenseInDepth,
                SignatureSuite::Mns2Ed25519MlDsa65,
                SignatureDomain::Evidence,
                0,
                None,
                Some(&exc_mns2_delivery),
                Some(&trusted_root),
                Some(AssuranceLabel::ReducedDiversity),
            ),
            Err(CryptoPolicyError::ExceptionScopeMismatch {
                suite: SuiteId::Mns2Ed25519MlDsa65,
            })
        );
        let exc_mns2_wrong_profile = VerifiedProfileException::from_verified(
            Sha512Digest::from_bytes([0x45; 64]),
            CryptoProfile::Cnsa2_0,
            0,
            SuiteId::Mns2Ed25519MlDsa65,
            ExceptionScope::SignatureDomain(SignatureDomain::Delivery),
            trusted_root,
        );
        let exc_mns2_wrong_epoch = VerifiedProfileException::from_verified(
            Sha512Digest::from_bytes([0x46; 64]),
            CryptoProfile::HybridDefenseInDepth,
            1,
            SuiteId::Mns2Ed25519MlDsa65,
            ExceptionScope::SignatureDomain(SignatureDomain::Delivery),
            trusted_root,
        );
        let exc_mns2_wrong_suite = VerifiedProfileException::from_verified(
            Sha512Digest::from_bytes([0x47; 64]),
            CryptoProfile::HybridDefenseInDepth,
            0,
            SuiteId::Mne2X25519MlKem768,
            ExceptionScope::SignatureDomain(SignatureDomain::Delivery),
            trusted_root,
        );
        for bad_exc in [
            &exc_mns2_wrong_profile,
            &exc_mns2_wrong_epoch,
            &exc_mns2_wrong_suite,
        ] {
            assert_eq!(
                validate_signature_policy(
                    CryptoProfile::HybridDefenseInDepth,
                    SignatureSuite::Mns2Ed25519MlDsa65,
                    SignatureDomain::Delivery,
                    0,
                    None,
                    Some(bad_exc),
                    Some(&trusted_root),
                    Some(AssuranceLabel::ReducedDiversity),
                ),
                Err(CryptoPolicyError::ExceptionScopeMismatch {
                    suite: SuiteId::Mns2Ed25519MlDsa65,
                })
            );
        }
        assert_eq!(
            validate_signature_policy(
                CryptoProfile::HybridDefenseInDepth,
                SignatureSuite::Mns2Ed25519MlDsa65,
                SignatureDomain::Delivery,
                0,
                None,
                Some(&exc_mns2_delivery),
                Some(&trusted_root),
                Some(AssuranceLabel::ReducedDiversity),
            ),
            Ok(PolicyDecision {
                profile: CryptoProfile::HybridDefenseInDepth,
                suite: SuiteId::Mns2Ed25519MlDsa65,
                assurance_label: AssuranceLabel::ReducedDiversity,
                crypto_reduced_family_diversity: false,
            })
        );

        // Cross-profile mixing refused.
        assert_eq!(
            validate_signature_policy(
                CryptoProfile::Cnsa2_0,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                SignatureDomain::Delivery,
                1,
                Some(&sel_cnsa_e1),
                None,
                Some(&trusted_root),
                None,
            ),
            Err(CryptoPolicyError::SuiteNotAdmittedByProfile {
                profile: CryptoProfile::Cnsa2_0,
                suite: SuiteId::Mns3Ed25519MlDsa65Slh192s,
            })
        );

        // CNSA 2.0 single-family on Delivery has no warning; on TenantAuthorization/TrustRootUpdate/Evidence/ExecutionException emits warning.
        let cnsa_delivery = validate_signature_policy(
            CryptoProfile::Cnsa2_0,
            SignatureSuite::Cnsa2MlDsa87,
            SignatureDomain::Delivery,
            1,
            Some(&sel_cnsa_e1),
            None,
            Some(&trusted_root),
            Some(AssuranceLabel::CnsaSingleFamily),
        );
        assert_eq!(
            cnsa_delivery,
            Ok(PolicyDecision {
                profile: CryptoProfile::Cnsa2_0,
                suite: SuiteId::Cnsa2MlDsa87,
                assurance_label: AssuranceLabel::CnsaSingleFamily,
                crypto_reduced_family_diversity: false,
            })
        );
        for domain in [
            SignatureDomain::TenantAuthorization,
            SignatureDomain::TrustRootUpdate,
            SignatureDomain::Evidence,
            SignatureDomain::ExecutionException,
            SignatureDomain::CustodyAuthorityRegistration,
            SignatureDomain::IndependentVerifierAuthorization,
            SignatureDomain::PolicyAutoCorrectAuthorization,
            SignatureDomain::PolicyOwnershipLedger,
            SignatureDomain::PolicyDesiredScope,
            SignatureDomain::PolicyDeletionConfirmation,
            SignatureDomain::PolicyDistributionRights,
            SignatureDomain::PolicyLegalHoldSnapshot,
            SignatureDomain::PolicyRetentionProvenance,
            SignatureDomain::PatchCatalogSnapshot,
            SignatureDomain::PatchOfflineBundle,
            SignatureDomain::PatchDecisionNotToPatch,
            SignatureDomain::PatchEmergencyAgeWaiver,
            SignatureDomain::PatchPauseReceipt,
            SignatureDomain::PatchReversalFixture,
            SignatureDomain::FreshnessAnchor,
        ] {
            let dec = validate_signature_policy(
                CryptoProfile::Cnsa2_0,
                SignatureSuite::Cnsa2MlDsa87,
                domain,
                1,
                Some(&sel_cnsa_e1),
                None,
                Some(&trusted_root),
                None,
            );
            assert_eq!(
                dec,
                Ok(PolicyDecision {
                    profile: CryptoProfile::Cnsa2_0,
                    suite: SuiteId::Cnsa2MlDsa87,
                    assurance_label: AssuranceLabel::CnsaSingleFamily,
                    crypto_reduced_family_diversity: true,
                })
            );
            if let Ok(d) = dec {
                assert_eq!(d.warning(), Some(REDUCED_FAMILY_DIVERSITY_WARNING));
            }
        }
        assert_eq!(
            validate_signature_policy(
                CryptoProfile::Cnsa2_0,
                SignatureSuite::Cnsa2MlDsa87,
                SignatureDomain::Delivery,
                1,
                Some(&sel_cnsa_e1),
                Some(&exc_mns2_delivery),
                Some(&trusted_root),
                None,
            ),
            Err(CryptoPolicyError::ExceptionForbiddenForSuite {
                suite: SuiteId::Cnsa2MlDsa87,
            })
        );

        // CNSA hash-hedged admitted ONLY in TrustRootUpdate, Evidence, ExecutionException,
        // CustodyAuthorityRegistration, FreshnessAnchor, the seven dedicated policy domains, and
        // the six dedicated patch domains.
        for domain in [
            SignatureDomain::TrustRootUpdate,
            SignatureDomain::Evidence,
            SignatureDomain::ExecutionException,
            SignatureDomain::CustodyAuthorityRegistration,
            SignatureDomain::PolicyAutoCorrectAuthorization,
            SignatureDomain::PolicyOwnershipLedger,
            SignatureDomain::PolicyDesiredScope,
            SignatureDomain::PolicyDeletionConfirmation,
            SignatureDomain::PolicyDistributionRights,
            SignatureDomain::PolicyLegalHoldSnapshot,
            SignatureDomain::PolicyRetentionProvenance,
            SignatureDomain::PatchCatalogSnapshot,
            SignatureDomain::PatchOfflineBundle,
            SignatureDomain::PatchDecisionNotToPatch,
            SignatureDomain::PatchEmergencyAgeWaiver,
            SignatureDomain::PatchPauseReceipt,
            SignatureDomain::PatchReversalFixture,
            SignatureDomain::FreshnessAnchor,
        ] {
            assert_eq!(
                validate_signature_policy(
                    CryptoProfile::Cnsa2_0,
                    SignatureSuite::Cnsa2MlDsa87Slh256s,
                    domain,
                    1,
                    Some(&sel_cnsa_e1),
                    None,
                    Some(&trusted_root),
                    Some(AssuranceLabel::CnsaHashHedged),
                ),
                Ok(PolicyDecision {
                    profile: CryptoProfile::Cnsa2_0,
                    suite: SuiteId::Cnsa2MlDsa87Slh256s,
                    assurance_label: AssuranceLabel::CnsaHashHedged,
                    crypto_reduced_family_diversity: true,
                })
            );
        }
        for domain in [
            SignatureDomain::Delivery,
            SignatureDomain::TenantAuthorization,
            SignatureDomain::ContentManifest,
            SignatureDomain::HandshakeAuthentication,
            SignatureDomain::HostIpcAuthorization,
            SignatureDomain::CustodyAttestation,
            SignatureDomain::IndependentVerifierAuthorization,
        ] {
            assert_eq!(
                validate_signature_policy(
                    CryptoProfile::Cnsa2_0,
                    SignatureSuite::Cnsa2MlDsa87Slh256s,
                    domain,
                    1,
                    Some(&sel_cnsa_e1),
                    None,
                    Some(&trusted_root),
                    None,
                ),
                Err(CryptoPolicyError::CnsaHashHedgedDomainNotAdmitted { domain })
            );
        }
        assert_eq!(
            validate_signature_policy(
                CryptoProfile::Cnsa2_0,
                SignatureSuite::Cnsa2MlDsa87Slh256s,
                SignatureDomain::Evidence,
                1,
                Some(&sel_cnsa_e1),
                Some(&exc_mns2_delivery),
                Some(&trusted_root),
                None,
            ),
            Err(CryptoPolicyError::ExceptionForbiddenForSuite {
                suite: SuiteId::Cnsa2MlDsa87Slh256s,
            })
        );
        assert_eq!(
            validate_signature_policy(
                CryptoProfile::Cnsa2_0,
                SignatureSuite::Cnsa2MlDsa87Slh256s,
                SignatureDomain::Evidence,
                1,
                Some(&sel_cnsa_e1),
                None,
                Some(&trusted_root),
                Some(AssuranceLabel::CnsaSingleFamily),
            ),
            Err(CryptoPolicyError::AssuranceLabelMismatch {
                expected: AssuranceLabel::CnsaHashHedged,
                observed: AssuranceLabel::CnsaSingleFamily,
            })
        );
        assert_eq!(
            validate_signature_policy(
                CryptoProfile::Cnsa2_0,
                SignatureSuite::Cnsa2MlDsa87,
                SignatureDomain::Delivery,
                0,
                None,
                None,
                Some(&trusted_root),
                None,
            ),
            Err(CryptoPolicyError::SelectionRefRequired {
                profile: CryptoProfile::Cnsa2_0,
                profile_epoch: 0,
            })
        );
    }

    #[test]
    fn negotiation_respects_preference_order_profile_isolation_exceptions_and_stop_gates() {
        let trusted_root =
            GovernanceTrustRootBinding::from_configured(Sha512Digest::from_bytes([0xEE; 64]), 1);
        let rogue_root =
            GovernanceTrustRootBinding::from_configured(Sha512Digest::from_bytes([0xFF; 64]), 1);
        let exc_mne2 = VerifiedProfileException::from_verified(
            Sha512Digest::from_bytes([0x66; 64]),
            CryptoProfile::HybridDefenseInDepth,
            0,
            SuiteId::Mne2X25519MlKem768,
            ExceptionScope::EnvelopePayloadClass(PayloadClass::Unprotected),
            trusted_root,
        );
        let exc_mns2 = VerifiedProfileException::from_verified(
            Sha512Digest::from_bytes([0x67; 64]),
            CryptoProfile::HybridDefenseInDepth,
            0,
            SuiteId::Mns2Ed25519MlDsa65,
            ExceptionScope::SignatureDomain(SignatureDomain::Delivery),
            trusted_root,
        );
        let exc_wrong_profile = VerifiedProfileException::from_verified(
            Sha512Digest::from_bytes([0x68; 64]),
            CryptoProfile::Cnsa2_0,
            0,
            SuiteId::Mne2X25519MlKem768,
            ExceptionScope::EnvelopePayloadClass(PayloadClass::Unprotected),
            trusted_root,
        );

        // Hybrid envelope prefers mne3 over mne2 when stop-gates are bypassed (test backend).
        assert_eq!(
            negotiate_suite(
                CryptoProfile::HybridDefenseInDepth,
                SuiteCategory::Envelope,
                &[SuiteId::Mne2X25519MlKem768, SuiteId::Mne3X25519MlKem768Hqc3],
                &[SuiteId::Mne2X25519MlKem768, SuiteId::Mne3X25519MlKem768Hqc3],
                false,
                None,
                None,
            )
            .map(AdvisoryNegotiatedSuite::suite),
            Ok(SuiteId::Mne3X25519MlKem768Hqc3)
        );
        // Under production availability WITHOUT a verified exception, offering [mne3, mne2] MUST
        // NOT silently fall back to mne2; it fails closed with SuiteUnavailable(ProtectedClassHqc).
        assert_eq!(
            negotiate_suite(
                CryptoProfile::HybridDefenseInDepth,
                SuiteCategory::Envelope,
                &[SuiteId::Mne2X25519MlKem768, SuiteId::Mne3X25519MlKem768Hqc3],
                &[SuiteId::Mne2X25519MlKem768, SuiteId::Mne3X25519MlKem768Hqc3],
                true,
                None,
                None,
            ),
            Err(CryptoPolicyError::SuiteUnavailable(
                StopGateLimitation::ProtectedClassHqc
            ))
        );
        // With a verified mne2 exception anchored to expected_trust_root, production availability admits mne2.
        assert_eq!(
            negotiate_suite(
                CryptoProfile::HybridDefenseInDepth,
                SuiteCategory::Envelope,
                &[SuiteId::Mne2X25519MlKem768, SuiteId::Mne3X25519MlKem768Hqc3],
                &[SuiteId::Mne2X25519MlKem768, SuiteId::Mne3X25519MlKem768Hqc3],
                true,
                Some(&exc_mne2),
                Some(&trusted_root),
            )
            .map(AdvisoryNegotiatedSuite::suite),
            Ok(SuiteId::Mne2X25519MlKem768)
        );
        // Unanchored or rogue-root exception fails closed during negotiation.
        assert_eq!(
            negotiate_suite(
                CryptoProfile::HybridDefenseInDepth,
                SuiteCategory::Envelope,
                &[SuiteId::Mne2X25519MlKem768, SuiteId::Mne3X25519MlKem768Hqc3],
                &[SuiteId::Mne2X25519MlKem768, SuiteId::Mne3X25519MlKem768Hqc3],
                true,
                Some(&exc_mne2),
                None,
            ),
            Err(CryptoPolicyError::TrustRootBindingMismatch)
        );
        assert_eq!(
            negotiate_suite(
                CryptoProfile::HybridDefenseInDepth,
                SuiteCategory::Envelope,
                &[SuiteId::Mne2X25519MlKem768, SuiteId::Mne3X25519MlKem768Hqc3],
                &[SuiteId::Mne2X25519MlKem768, SuiteId::Mne3X25519MlKem768Hqc3],
                true,
                Some(&exc_mne2),
                Some(&rogue_root),
            ),
            Err(CryptoPolicyError::TrustRootBindingMismatch)
        );
        // Offering only mne2 without exception fails closed with ExceptionRequiredForReducedSuite.
        assert_eq!(
            negotiate_suite(
                CryptoProfile::HybridDefenseInDepth,
                SuiteCategory::Envelope,
                &[SuiteId::Mne2X25519MlKem768],
                &[SuiteId::Mne2X25519MlKem768],
                true,
                None,
                None,
            ),
            Err(CryptoPolicyError::ExceptionRequiredForReducedSuite {
                suite: SuiteId::Mne2X25519MlKem768,
            })
        );
        // Offering only mne2 with mismatched suite, profile, or scope exception fails closed with
        // ExceptionScopeMismatch (including protected payload classes and cross-category scopes).
        let exc_mne2_protected = VerifiedProfileException::from_verified(
            Sha512Digest::from_bytes([0xC4; 64]),
            CryptoProfile::HybridDefenseInDepth,
            0,
            SuiteId::Mne2X25519MlKem768,
            ExceptionScope::EnvelopePayloadClass(PayloadClass::EscrowSecret),
            trusted_root,
        );
        let exc_mne2_sig_scope = VerifiedProfileException::from_verified(
            Sha512Digest::from_bytes([0xC5; 64]),
            CryptoProfile::HybridDefenseInDepth,
            0,
            SuiteId::Mne2X25519MlKem768,
            ExceptionScope::SignatureDomain(SignatureDomain::Delivery),
            trusted_root,
        );
        let exc_mns2_env_scope = VerifiedProfileException::from_verified(
            Sha512Digest::from_bytes([0xC6; 64]),
            CryptoProfile::HybridDefenseInDepth,
            0,
            SuiteId::Mns2Ed25519MlDsa65,
            ExceptionScope::EnvelopePayloadClass(PayloadClass::Unprotected),
            trusted_root,
        );
        let exc_wrong_suite_same_scope = VerifiedProfileException::from_verified(
            Sha512Digest::from_bytes([0xC7; 64]),
            CryptoProfile::HybridDefenseInDepth,
            0,
            SuiteId::Mne2X25519MlKem768,
            ExceptionScope::SignatureDomain(SignatureDomain::Delivery),
            trusted_root,
        );
        assert_eq!(
            negotiate_suite(
                CryptoProfile::HybridDefenseInDepth,
                SuiteCategory::Envelope,
                &[SuiteId::Mne2X25519MlKem768],
                &[SuiteId::Mne2X25519MlKem768],
                true,
                Some(&exc_mns2),
                Some(&trusted_root),
            ),
            Err(CryptoPolicyError::ExceptionScopeMismatch {
                suite: SuiteId::Mne2X25519MlKem768,
            })
        );
        assert_eq!(
            negotiate_suite(
                CryptoProfile::HybridDefenseInDepth,
                SuiteCategory::Envelope,
                &[SuiteId::Mne2X25519MlKem768],
                &[SuiteId::Mne2X25519MlKem768],
                true,
                Some(&exc_mne2_protected),
                Some(&trusted_root),
            ),
            Err(CryptoPolicyError::ExceptionScopeMismatch {
                suite: SuiteId::Mne2X25519MlKem768,
            })
        );
        assert_eq!(
            negotiate_suite(
                CryptoProfile::HybridDefenseInDepth,
                SuiteCategory::Envelope,
                &[SuiteId::Mne2X25519MlKem768],
                &[SuiteId::Mne2X25519MlKem768],
                true,
                Some(&exc_mne2_sig_scope),
                Some(&trusted_root),
            ),
            Err(CryptoPolicyError::ExceptionScopeMismatch {
                suite: SuiteId::Mne2X25519MlKem768,
            })
        );
        assert_eq!(
            negotiate_suite(
                CryptoProfile::HybridDefenseInDepth,
                SuiteCategory::Signature,
                &[SuiteId::Mns2Ed25519MlDsa65],
                &[SuiteId::Mns2Ed25519MlDsa65],
                true,
                Some(&exc_mns2_env_scope),
                Some(&trusted_root),
            ),
            Err(CryptoPolicyError::ExceptionScopeMismatch {
                suite: SuiteId::Mns2Ed25519MlDsa65,
            })
        );
        assert_eq!(
            negotiate_suite(
                CryptoProfile::HybridDefenseInDepth,
                SuiteCategory::Signature,
                &[SuiteId::Mns2Ed25519MlDsa65],
                &[SuiteId::Mns2Ed25519MlDsa65],
                true,
                Some(&exc_wrong_suite_same_scope),
                Some(&trusted_root),
            ),
            Err(CryptoPolicyError::ExceptionScopeMismatch {
                suite: SuiteId::Mns2Ed25519MlDsa65,
            })
        );
        assert_eq!(
            negotiate_suite(
                CryptoProfile::HybridDefenseInDepth,
                SuiteCategory::Signature,
                &[SuiteId::Mns2Ed25519MlDsa65],
                &[SuiteId::Mns2Ed25519MlDsa65],
                true,
                Some(&exc_mns2),
                Some(&trusted_root),
            )
            .map(AdvisoryNegotiatedSuite::suite),
            Ok(SuiteId::Mns2Ed25519MlDsa65)
        );
        assert_eq!(
            negotiate_suite(
                CryptoProfile::HybridDefenseInDepth,
                SuiteCategory::Envelope,
                &[SuiteId::Mne2X25519MlKem768],
                &[SuiteId::Mne2X25519MlKem768],
                true,
                Some(&exc_wrong_profile),
                Some(&trusted_root),
            ),
            Err(CryptoPolicyError::ExceptionScopeMismatch {
                suite: SuiteId::Mne2X25519MlKem768,
            })
        );
        assert_eq!(
            negotiate_suite(
                CryptoProfile::HybridDefenseInDepth,
                SuiteCategory::Envelope,
                &[SuiteId::Mne3X25519MlKem768Hqc3],
                &[SuiteId::Mne3X25519MlKem768Hqc3],
                true,
                None,
                None,
            ),
            Err(CryptoPolicyError::SuiteUnavailable(
                StopGateLimitation::ProtectedClassHqc
            ))
        );

        // Cross-profile offers never negotiate across profiles.
        assert_eq!(
            negotiate_suite(
                CryptoProfile::HybridDefenseInDepth,
                SuiteCategory::Envelope,
                &[SuiteId::Cnsa2MlKem1024Aes256Gcm],
                &[SuiteId::Cnsa2MlKem1024Aes256Gcm],
                false,
                None,
                None,
            ),
            Err(CryptoPolicyError::NoCommonSuite {
                profile: CryptoProfile::HybridDefenseInDepth,
                category: SuiteCategory::Envelope,
            })
        );
        assert_eq!(
            negotiate_suite(
                CryptoProfile::HybridDefenseInDepth,
                SuiteCategory::ReleaseSignature,
                &[SuiteId::Cnsa2ReleaseLmsSha256M32H20W8],
                &[SuiteId::Cnsa2ReleaseLmsSha256M32H20W8],
                false,
                None,
                None,
            ),
            Err(CryptoPolicyError::NoCommonSuite {
                profile: CryptoProfile::HybridDefenseInDepth,
                category: SuiteCategory::ReleaseSignature,
            })
        );

        // CNSA TLS and ReleaseSignature stop-gates surface exact limitations.
        assert_eq!(
            negotiate_suite(
                CryptoProfile::Cnsa2_0,
                SuiteCategory::Tls,
                &[SuiteId::Cnsa2TlsDraft06],
                &[SuiteId::Cnsa2TlsDraft06],
                true,
                None,
                None,
            ),
            Err(CryptoPolicyError::SuiteUnavailable(
                StopGateLimitation::Cnsa2TlsDraft
            ))
        );
        assert_eq!(
            negotiate_suite(
                CryptoProfile::Cnsa2_0,
                SuiteCategory::ReleaseSignature,
                &[SuiteId::Cnsa2ReleaseLmsSha256M32H20W8],
                &[SuiteId::Cnsa2ReleaseLmsSha256M32H20W8],
                true,
                None,
                None,
            ),
            Err(CryptoPolicyError::SuiteUnavailable(
                StopGateLimitation::Cnsa2ReleaseLms
            ))
        );

        // Asymmetric offers: a suite supported by only one peer must never be selected; reduced
        // common suite still requires a verified exception.
        assert_eq!(
            negotiate_suite(
                CryptoProfile::HybridDefenseInDepth,
                SuiteCategory::Envelope,
                &[SuiteId::Mne3X25519MlKem768Hqc3, SuiteId::Mne2X25519MlKem768],
                &[SuiteId::Mne2X25519MlKem768],
                false,
                Some(&exc_mne2),
                Some(&trusted_root),
            )
            .map(AdvisoryNegotiatedSuite::suite),
            Ok(SuiteId::Mne2X25519MlKem768)
        );
        assert_eq!(
            negotiate_suite(
                CryptoProfile::HybridDefenseInDepth,
                SuiteCategory::Envelope,
                &[SuiteId::Mne2X25519MlKem768],
                &[SuiteId::Mne3X25519MlKem768Hqc3, SuiteId::Mne2X25519MlKem768],
                false,
                Some(&exc_mne2),
                Some(&trusted_root),
            )
            .map(AdvisoryNegotiatedSuite::suite),
            Ok(SuiteId::Mne2X25519MlKem768)
        );
        assert_eq!(
            negotiate_suite(
                CryptoProfile::HybridDefenseInDepth,
                SuiteCategory::Envelope,
                &[SuiteId::Mne3X25519MlKem768Hqc3],
                &[],
                false,
                None,
                None,
            ),
            Err(CryptoPolicyError::NoCommonSuite {
                profile: CryptoProfile::HybridDefenseInDepth,
                category: SuiteCategory::Envelope,
            })
        );

        // All error variants format cleanly and map to exit code 8.
        let errs = [
            CryptoPolicyError::SuiteNotAdmittedByProfile {
                profile: CryptoProfile::Cnsa2_0,
                suite: SuiteId::Mne3X25519MlKem768Hqc3,
            },
            CryptoPolicyError::ProtectedClassRequiresMne3 {
                payload_class: PayloadClass::Backup,
                suite: EnvelopeSuite::Mne2X25519MlKem768,
            },
            CryptoPolicyError::ExceptionRequiredForReducedSuite {
                suite: SuiteId::Mne2X25519MlKem768,
            },
            CryptoPolicyError::ExceptionForbiddenForSuite {
                suite: SuiteId::Mne3X25519MlKem768Hqc3,
            },
            CryptoPolicyError::SelectionRefRequired {
                profile: CryptoProfile::Cnsa2_0,
                profile_epoch: 0,
            },
            CryptoPolicyError::SelectionScopeMismatch {
                expected_profile: CryptoProfile::HybridDefenseInDepth,
                expected_epoch: 1,
                verified_profile: CryptoProfile::Cnsa2_0,
                verified_epoch: 2,
            },
            CryptoPolicyError::ExceptionScopeMismatch {
                suite: SuiteId::Mne2X25519MlKem768,
            },
            CryptoPolicyError::CnsaHashHedgedDomainNotAdmitted {
                domain: SignatureDomain::Delivery,
            },
            CryptoPolicyError::AssuranceLabelMismatch {
                expected: AssuranceLabel::FullDiversity,
                observed: AssuranceLabel::ReducedDiversity,
            },
            CryptoPolicyError::SuiteUnavailable(StopGateLimitation::ProtectedClassHqc),
            CryptoPolicyError::TrustRootBindingMismatch,
            CryptoPolicyError::NoCommonSuite {
                profile: CryptoProfile::HybridDefenseInDepth,
                category: SuiteCategory::Tls,
            },
        ];
        for err in errs {
            assert_eq!(err.code(), CRYPTO_PROFILE_UNAVAILABLE_CODE);
            assert_eq!(err.exit_code(), MunioExitCode::CryptoProfileUnavailable);
            assert!(!format!("{err}").is_empty());
            let dyn_err: &dyn core::error::Error = &err;
            assert!(dyn_err.source().is_none());
        }
        let cnsa_err = CryptoPolicyError::CnsaHashHedgedDomainNotAdmitted {
            domain: SignatureDomain::Delivery,
        };
        assert_eq!(
            format!("{cnsa_err}"),
            "cnsa2-mldsa87-slh256s-01 is admitted only in CNSA hash-hedged governance, audit, and anchor domains, got `delivery`"
        );
    }

    #[test]
    fn governance_trust_root_binding_constant_time_eq_and_epoch_accessor_cover_all_words() {
        let base_bytes = [0x5Au8; 64];
        let base =
            GovernanceTrustRootBinding::from_configured(Sha512Digest::from_bytes(base_bytes), 42);
        assert_eq!(base.root_epoch(), 42);
        assert_eq!(base.keyset_digest().as_bytes(), &base_bytes);
        assert_eq!(
            base,
            GovernanceTrustRootBinding::from_configured(Sha512Digest::from_bytes(base_bytes), 42)
        );
        assert_ne!(
            base,
            GovernanceTrustRootBinding::from_configured(Sha512Digest::from_bytes(base_bytes), 43)
        );

        // Single-byte flips across every byte position kill `|` -> `&` mutations.
        for idx in 0..64 {
            let mut mutated = base_bytes;
            mutated[idx] ^= 0x01;
            let other =
                GovernanceTrustRootBinding::from_configured(Sha512Digest::from_bytes(mutated), 42);
            assert_ne!(base, other, "single-byte flip at {idx} must differ");
        }

        // Identical bit flips in each pair of adjacent 8-byte words kill `|` -> `^` mutations.
        for word in 0..7 {
            let mut mutated = base_bytes;
            mutated[word * 8] ^= 0x80;
            mutated[(word + 1) * 8] ^= 0x80;
            let other =
                GovernanceTrustRootBinding::from_configured(Sha512Digest::from_bytes(mutated), 42);
            assert_ne!(
                base,
                other,
                "paired word flip at words {word}/{} must differ",
                word + 1
            );
        }
    }

    #[test]
    fn signature_suite_classical_component_predicates_match_registry() {
        assert_eq!(
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s.classical_component_algorithms(),
            &["ed25519"]
        );
        assert_eq!(
            SignatureSuite::Mns2Ed25519MlDsa65.classical_component_algorithms(),
            &["ed25519"]
        );
        assert!(
            SignatureSuite::Cnsa2MlDsa87
                .classical_component_algorithms()
                .is_empty()
        );
        assert!(
            SignatureSuite::Cnsa2MlDsa87Slh256s
                .classical_component_algorithms()
                .is_empty()
        );

        assert!(SignatureSuite::Mns3Ed25519MlDsa65Slh192s.is_classical_component("ed25519"));
        assert!(!SignatureSuite::Mns3Ed25519MlDsa65Slh192s.is_classical_component("ml-dsa-65"));
        assert!(
            !SignatureSuite::Mns3Ed25519MlDsa65Slh192s.is_classical_component("slh-dsa-sha2-192s")
        );
        assert!(SignatureSuite::Mns2Ed25519MlDsa65.is_classical_component("ed25519"));
        assert!(!SignatureSuite::Mns2Ed25519MlDsa65.is_classical_component("ml-dsa-65"));
        assert!(!SignatureSuite::Cnsa2MlDsa87.is_classical_component("ml-dsa-87"));
        assert!(!SignatureSuite::Cnsa2MlDsa87.is_classical_component("ed25519"));
        assert!(!SignatureSuite::Cnsa2MlDsa87Slh256s.is_classical_component("ml-dsa-87"));
        assert!(!SignatureSuite::Cnsa2MlDsa87Slh256s.is_classical_component("slh-dsa-sha2-256s"));
    }
}

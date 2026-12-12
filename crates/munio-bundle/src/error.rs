//! Typed fail-closed error taxonomy for `MNB-1` portable bundle export, parsing,
//! verification, import transactions, and round-trip comparison.

use core::fmt;

use munio_contracts::ids::format_escaped_bounded;
use munio_contracts::mcj1::Mcj1Error;
use munio_contracts::mnb1_header::{Mnb1ArchivePathError, Mnb1HeaderError};
use munio_crypto::digest::DigestError;
use munio_crypto::registry::CRYPTO_PROFILE_UNAVAILABLE_CODE;
use munio_crypto::verify::PolicyVerifyError;
use munio_custody::protection::ProtectedSealError;
use munio_custody::sign::CustodySignError;
use munio_kernel::KernelError;

/// Maximum displayed characters for untrusted strings inside diagnostic messages.
const MAX_DIAG_CHARS: usize = 64;

/// Fail-closed error returned by `MNB-1` archive, manifest, import, and round-trip operations.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BundleError {
    /// Archive, manifest, object, nesting, or path length exceeded admitted policy limits
    /// (`size_limit`). No partial promotion occurs.
    SizeLimit {
        /// Stable machine-readable dimension that exceeded its limit.
        dimension: &'static str,
    },
    /// Archive byte stream is truncated, contains non-zero padding, or has malformed EOF blocks.
    ArchiveFormat {
        /// Short static diagnostic detail.
        detail: &'static str,
    },
    /// Underlying `MNB-1` ustar header parser rejected a 512-byte header block.
    Header(Mnb1HeaderError),
    /// Archive-wide path-set check rejected an exact, case-fold, or prefix collision.
    PathCollision(Mnb1ArchivePathError),
    /// Header violates strict `MNB-1` canonical field constraints (non-0644 mode, non-zero
    /// uid/gid/mtime, non-empty owner/group, directory/link typeflag, or non-canonical octal).
    NonCanonicalHeader {
        /// Short static diagnostic detail.
        detail: &'static str,
    },
    /// Archive entries are not sorted in strict lexical UTF-8 byte order.
    NonLexicalOrder,
    /// Entry path violates `MNB-1` allowed path grammar (`manifest.json`, `trust/*`,
    /// `objects/<alg>/<hex>`, `signatures/root/<version>/<key-id>.json`, or
    /// `signatures/<role>/<key-id>.json`).
    InvalidEntryPath {
        /// Sanitized offending path snippet.
        path: String,
    },
    /// Archive contains an entry not declared in `manifest.json` or the authenticated role
    /// signature set.
    UndeclaredEntry {
        /// Sanitized offending path snippet.
        path: String,
    },
    /// Archive is missing an entry declared in `manifest.json` or required by role thresholds.
    MissingEntry {
        /// Sanitized missing path snippet.
        path: String,
    },
    /// Entry size or cryptographic digest does not match manifest, path, or TUF target metadata.
    DigestMismatch {
        /// Sanitized offending path snippet.
        path: String,
    },
    /// MCJ-1 parsing or canonicalization failed.
    Mcj1(Mcj1Error),
    /// Manifest or TUF metadata violates required schema structure or field constraints.
    SchemaViolation {
        /// Short static diagnostic detail.
        detail: &'static str,
    },
    /// Explicit `schema_version` is unsupported (no silent fallback).
    UnsupportedSchemaVersion {
        /// Sanitized observed version string.
        observed: String,
    },
    /// Explicit `bundle_format` is not `MNB-1`.
    UnsupportedBundleFormat {
        /// Sanitized observed format string.
        observed: String,
    },
    /// Record declares an unknown critical extension that this reader cannot enforce.
    UnknownCriticalExtension {
        /// Sanitized unknown extension name.
        extension: String,
    },
    /// No out-of-band pinned trust root exists for the required artifact class.
    TrustRootUnpinned,
    /// TUF root continuity, threshold, delegation, or metadata hash binding failed.
    TrustChainInvalid {
        /// Short static diagnostic detail.
        detail: &'static str,
    },
    /// Detached co-signature policy or cryptographic AND-verification failed.
    SignatureVerify(PolicyVerifyError),
    /// Custody signing failed during export.
    CustodySign(CustodySignError),
    /// Custody protected-payload sealing or verification failed (including HQC-3 gate refusal).
    CustodyProtection(ProtectedSealError),
    /// Cryptographic digest computation failed.
    Digest(DigestError),
    /// Metadata has expired beyond the admitted bounded clock uncertainty window.
    ExpiredMetadata {
        /// Which metadata role expired.
        role: &'static str,
    },
    /// Monotonic version or revocation epoch failed local trust-floor admission.
    MonotonicityViolation {
        /// Underlying kernel trust-floor error when available.
        detail: &'static str,
    },
    /// Kernel trust-floor admission refused the candidate update.
    TrustFloor(KernelError),
    /// Bundle tenant does not match destination tenant and no valid adoption ceremony authorizes it.
    TenantBindingViolation,
    /// Protected payload class was provided without a custody-minted `Sealed<BundleAtRest>`.
    ProtectedPayloadRequired,
    /// Embedded evidence record failed `munio-evidence` validation.
    EvidenceValidation {
        /// Short static diagnostic detail.
        detail: &'static str,
    },
    /// Storage-neutral staging, fsync, or atomic commit callback failed.
    StagingFailed {
        /// Short static diagnostic detail.
        detail: &'static str,
    },
    /// Round-trip comparison detected a byte or MCJ-1 semantic divergence.
    RoundTripMismatch {
        /// Short static diagnostic detail.
        detail: &'static str,
    },
}

impl BundleError {
    /// Sanitize an untrusted dynamic string for safe inclusion in diagnostic fields.
    #[must_use]
    pub(crate) fn sanitize(raw: &str) -> String {
        format_escaped_bounded(raw, MAX_DIAG_CHARS)
    }

    /// Returns `true` when this error maps to the `size_limit` admission rejection class.
    #[must_use]
    pub const fn is_size_limit(&self) -> bool {
        matches!(self, Self::SizeLimit { .. })
    }

    /// Returns `true` when this error reflects an unavailable cryptographic profile
    /// (`crypto_profile_unavailable`, CLI exit code `8`).
    #[must_use]
    pub fn is_crypto_profile_unavailable(&self) -> bool {
        matches!(
            self,
            Self::CustodyProtection(err) if err.code() == CRYPTO_PROFILE_UNAVAILABLE_CODE
        )
    }
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SizeLimit { dimension } => {
                write!(f, "MNB-1 size_limit exceeded: {dimension}")
            }
            Self::ArchiveFormat { detail } => write!(f, "MNB-1 archive format error: {detail}"),
            Self::Header(err) => write!(f, "MNB-1 ustar header error: {err}"),
            Self::PathCollision(err) => write!(f, "MNB-1 archive path collision: {err}"),
            Self::NonCanonicalHeader { detail } => {
                write!(f, "MNB-1 non-canonical ustar header: {detail}")
            }
            Self::NonLexicalOrder => {
                f.write_str("MNB-1 archive entries are not in strict lexical UTF-8 byte order")
            }
            Self::InvalidEntryPath { path } => {
                write!(f, "MNB-1 invalid archive entry path: {path}")
            }
            Self::UndeclaredEntry { path } => {
                write!(f, "MNB-1 archive contains undeclared entry: {path}")
            }
            Self::MissingEntry { path } => {
                write!(f, "MNB-1 archive is missing declared entry: {path}")
            }
            Self::DigestMismatch { path } => {
                write!(f, "MNB-1 digest or size mismatch for entry: {path}")
            }
            Self::Mcj1(err) => write!(f, "MNB-1 canonical JSON error: {err}"),
            Self::SchemaViolation { detail } => write!(f, "MNB-1 schema violation: {detail}"),
            Self::UnsupportedSchemaVersion { observed } => {
                write!(f, "MNB-1 unsupported schema_version: {observed}")
            }
            Self::UnsupportedBundleFormat { observed } => {
                write!(f, "MNB-1 unsupported bundle_format: {observed}")
            }
            Self::UnknownCriticalExtension { extension } => {
                write!(f, "MNB-1 unknown critical extension: {extension}")
            }
            Self::TrustRootUnpinned => {
                f.write_str("MNB-1 import refused: no out-of-band pinned trust root")
            }
            Self::TrustChainInvalid { detail } => {
                write!(f, "MNB-1 trust chain verification failed: {detail}")
            }
            Self::SignatureVerify(err) => {
                write!(f, "MNB-1 detached signature verification failed: {err}")
            }
            Self::CustodySign(err) => write!(f, "MNB-1 custody signing failed: {err}"),
            Self::CustodyProtection(err) => {
                write!(f, "MNB-1 custody payload protection error: {err}")
            }
            Self::Digest(err) => write!(f, "MNB-1 digest error: {err}"),
            Self::ExpiredMetadata { role } => {
                write!(f, "MNB-1 metadata expired for role: {role}")
            }
            Self::MonotonicityViolation { detail } => {
                write!(
                    f,
                    "MNB-1 monotonic version or revocation violation: {detail}"
                )
            }
            Self::TrustFloor(err) => write!(f, "MNB-1 trust-floor refusal: {err}"),
            Self::TenantBindingViolation => {
                f.write_str("MNB-1 foreign-tenant bundle refused without adoption ceremony")
            }
            Self::ProtectedPayloadRequired => {
                f.write_str("MNB-1 protected payload class requires a custody-sealed envelope")
            }
            Self::EvidenceValidation { detail } => {
                write!(f, "MNB-1 embedded evidence validation failed: {detail}")
            }
            Self::StagingFailed { detail } => {
                write!(f, "MNB-1 import staging or atomic commit failed: {detail}")
            }
            Self::RoundTripMismatch { detail } => {
                write!(f, "MNB-1 round-trip comparison mismatch: {detail}")
            }
        }
    }
}

impl std::error::Error for BundleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Header(err) => Some(err),
            Self::PathCollision(err) => Some(err),
            Self::Mcj1(err) => Some(err),
            Self::SignatureVerify(err) => Some(err),
            Self::CustodySign(err) => Some(err),
            Self::CustodyProtection(err) => Some(err),
            Self::Digest(err) => Some(err),
            Self::TrustFloor(err) => Some(err),
            Self::SizeLimit { .. }
            | Self::ArchiveFormat { .. }
            | Self::NonCanonicalHeader { .. }
            | Self::NonLexicalOrder
            | Self::InvalidEntryPath { .. }
            | Self::UndeclaredEntry { .. }
            | Self::MissingEntry { .. }
            | Self::DigestMismatch { .. }
            | Self::SchemaViolation { .. }
            | Self::UnsupportedSchemaVersion { .. }
            | Self::UnsupportedBundleFormat { .. }
            | Self::UnknownCriticalExtension { .. }
            | Self::TrustRootUnpinned
            | Self::TrustChainInvalid { .. }
            | Self::ExpiredMetadata { .. }
            | Self::MonotonicityViolation { .. }
            | Self::TenantBindingViolation
            | Self::ProtectedPayloadRequired
            | Self::EvidenceValidation { .. }
            | Self::StagingFailed { .. }
            | Self::RoundTripMismatch { .. } => None,
        }
    }
}

impl From<Mnb1HeaderError> for BundleError {
    fn from(value: Mnb1HeaderError) -> Self {
        Self::Header(value)
    }
}

impl From<Mnb1ArchivePathError> for BundleError {
    fn from(value: Mnb1ArchivePathError) -> Self {
        Self::PathCollision(value)
    }
}

impl From<Mcj1Error> for BundleError {
    fn from(value: Mcj1Error) -> Self {
        Self::Mcj1(value)
    }
}

impl From<PolicyVerifyError> for BundleError {
    fn from(value: PolicyVerifyError) -> Self {
        Self::SignatureVerify(value)
    }
}

impl From<CustodySignError> for BundleError {
    fn from(value: CustodySignError) -> Self {
        Self::CustodySign(value)
    }
}

impl From<ProtectedSealError> for BundleError {
    fn from(value: ProtectedSealError) -> Self {
        Self::CustodyProtection(value)
    }
}

impl From<DigestError> for BundleError {
    fn from(value: DigestError) -> Self {
        Self::Digest(value)
    }
}

impl From<KernelError> for BundleError {
    fn from(value: KernelError) -> Self {
        Self::TrustFloor(value)
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use munio_contracts::mcj1::Mcj1Error;
    use munio_contracts::mnb1_header::{Mnb1ArchivePathError, Mnb1HeaderError};
    use munio_crypto::digest::DigestError;
    use munio_crypto::registry::StopGateLimitation;
    use munio_crypto::verify::{PolicyVerifyError, VerifyError};
    use munio_custody::protection::ProtectedSealError;
    use munio_custody::sign::CustodySignError;
    use munio_kernel::KernelError;

    use super::BundleError;

    #[test]
    fn error_helpers_and_sources_cover_all_variants() {
        let size = BundleError::SizeLimit {
            dimension: "manifest_bytes",
        };
        assert!(size.is_size_limit());
        assert!(!size.is_crypto_profile_unavailable());
        assert!(size.to_string().contains("size_limit"));
        assert!(size.source().is_none());

        let unavail = BundleError::from(ProtectedSealError::StopGate(
            StopGateLimitation::ProtectedClassHqc,
        ));
        assert!(unavail.is_crypto_profile_unavailable());
        assert!(!unavail.is_size_limit());
        assert!(unavail.source().is_some());
        assert!(unavail.to_string().contains("protection"));

        let wrapped: Vec<BundleError> = vec![
            BundleError::from(Mnb1HeaderError::InvalidMagic),
            BundleError::from(Mnb1ArchivePathError::DuplicatePath),
            BundleError::from(Mcj1Error::UnexpectedEof),
            BundleError::from(PolicyVerifyError::Integrity(VerifyError::Integrity)),
            BundleError::from(CustodySignError::Integrity),
            BundleError::from(DigestError::InputTooLong),
            BundleError::from(KernelError::TenantMismatch),
        ];
        for err in &wrapped {
            assert!(err.source().is_some(), "expected source for {err}");
            assert!(!err.to_string().is_empty());
        }

        let plain: Vec<BundleError> = vec![
            BundleError::ArchiveFormat {
                detail: "truncated",
            },
            BundleError::NonCanonicalHeader { detail: "mode" },
            BundleError::NonLexicalOrder,
            BundleError::InvalidEntryPath {
                path: BundleError::sanitize("bad\npath"),
            },
            BundleError::UndeclaredEntry {
                path: "extra".to_owned(),
            },
            BundleError::MissingEntry {
                path: "missing".to_owned(),
            },
            BundleError::DigestMismatch {
                path: "objects/sha256/00".to_owned(),
            },
            BundleError::SchemaViolation { detail: "missing" },
            BundleError::UnsupportedSchemaVersion {
                observed: "9.9".to_owned(),
            },
            BundleError::UnsupportedBundleFormat {
                observed: "TAR".to_owned(),
            },
            BundleError::UnknownCriticalExtension {
                extension: "x-unknown".to_owned(),
            },
            BundleError::TrustRootUnpinned,
            BundleError::TrustChainInvalid {
                detail: "threshold",
            },
            BundleError::ExpiredMetadata { role: "timestamp" },
            BundleError::MonotonicityViolation { detail: "rollback" },
            BundleError::TenantBindingViolation,
            BundleError::ProtectedPayloadRequired,
            BundleError::EvidenceValidation { detail: "schema" },
            BundleError::StagingFailed { detail: "io" },
            BundleError::RoundTripMismatch { detail: "bytes" },
        ];
        for err in &plain {
            assert!(err.source().is_none(), "expected no source for {err}");
            assert!(!err.to_string().is_empty());
        }
    }
}

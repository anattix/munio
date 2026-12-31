//! Typed error taxonomy and stable exit-code mapping for `munio-app`.

use std::fmt;

use munio_bundle::BundleError;
use munio_contracts::ids::MunioExitCode;
use munio_crypto::digest::DigestError;
use munio_crypto::registry::{CRYPTO_PROFILE_UNAVAILABLE_CODE, StopGateLimitation};
use munio_custody::protection::ProtectedSealError;
use munio_evidence::verifier::EvidenceError;
use munio_kernel::KernelError;
use munio_support_profiles::register::TargetError;

/// Mode-neutral application error carrying a stable machine code and CLI exit code.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AppError {
    /// Input failed canonical parsing, schema, or digest verification.
    Validation {
        /// Stable machine-readable error code.
        code: &'static str,
        /// Human-readable diagnostic message.
        detail: String,
    },
    /// Authorization preflight denied the requested operation.
    AuthDenied {
        /// Stable machine-readable error code.
        code: &'static str,
        /// Human-readable diagnostic message.
        detail: String,
    },
    /// Requested capability, support profile, or domain resource was not found.
    NotFound {
        /// Stable machine-readable error code.
        code: &'static str,
        /// Human-readable diagnostic message.
        detail: String,
    },
    /// Operation conflicted with existing durable state (for example duplicate receipt payload or
    /// anchor digest equivocation).
    Conflict {
        /// Stable machine-readable error code.
        code: &'static str,
        /// Human-readable diagnostic message.
        detail: String,
    },
    /// Security, trust-floor, signature, or restore policy refused the operation.
    PolicyRefused {
        /// Stable machine-readable error code.
        code: &'static str,
        /// Human-readable diagnostic message.
        detail: String,
    },
    /// Required cryptographic profile or protected-class suite is unavailable or stop-gated.
    CryptoProfileUnavailable {
        /// Stable machine-readable error code.
        code: &'static str,
        /// Optional normative limitation identifier (for example `LIM-PROTECTED-CLASS-HQC`).
        limitation: Option<&'static str>,
        /// Human-readable diagnostic message.
        detail: String,
    },
    /// Storage or freshness-anchor port returned an adapter error.
    Storage {
        /// Stable machine-readable error code.
        code: &'static str,
        /// Human-readable diagnostic message.
        detail: String,
    },
    /// Unrecognized future variant from a `#[non_exhaustive]` upstream domain error enum.
    Unclassified {
        /// Stable machine-readable error code.
        code: &'static str,
        /// Human-readable diagnostic message.
        detail: String,
    },
}

impl AppError {
    /// Construct a validation error.
    #[must_use]
    pub fn validation(code: &'static str, detail: impl Into<String>) -> Self {
        Self::Validation {
            code,
            detail: detail.into(),
        }
    }

    /// Construct an authorization-denied error.
    #[must_use]
    pub fn auth_denied(code: &'static str, detail: impl Into<String>) -> Self {
        Self::AuthDenied {
            code,
            detail: detail.into(),
        }
    }

    /// Construct a not-found error.
    #[must_use]
    pub fn not_found(code: &'static str, detail: impl Into<String>) -> Self {
        Self::NotFound {
            code,
            detail: detail.into(),
        }
    }

    /// Construct a state-conflict error.
    #[must_use]
    pub fn conflict(code: &'static str, detail: impl Into<String>) -> Self {
        Self::Conflict {
            code,
            detail: detail.into(),
        }
    }

    /// Construct a policy-refusal error.
    #[must_use]
    pub fn policy_refused(code: &'static str, detail: impl Into<String>) -> Self {
        Self::PolicyRefused {
            code,
            detail: detail.into(),
        }
    }

    /// Construct a stop-gate / unavailable cryptographic profile error (exit code `8`).
    #[must_use]
    pub fn crypto_profile_unavailable(
        limitation: Option<&'static str>,
        detail: impl Into<String>,
    ) -> Self {
        Self::CryptoProfileUnavailable {
            code: CRYPTO_PROFILE_UNAVAILABLE_CODE,
            limitation,
            detail: detail.into(),
        }
    }

    /// Construct a storage or anchor port adapter error.
    #[must_use]
    pub fn storage(code: &'static str, detail: impl Into<String>) -> Self {
        Self::Storage {
            code,
            detail: detail.into(),
        }
    }

    /// Construct an unclassified fallback error for unrecognized upstream `#[non_exhaustive]`
    /// variants.
    #[must_use]
    pub fn unclassified(code: &'static str, detail: impl Into<String>) -> Self {
        Self::Unclassified {
            code,
            detail: detail.into(),
        }
    }

    /// Construct the fail-closed production stop-gate error for protected payload classes.
    #[must_use]
    pub fn protected_class_stop_gate(detail: impl Into<String>) -> Self {
        Self::CryptoProfileUnavailable {
            code: StopGateLimitation::ProtectedClassHqc.error_code(),
            limitation: Some(StopGateLimitation::ProtectedClassHqc.as_str()),
            detail: detail.into(),
        }
    }

    /// Map a [`DigestError`] into a validation [`AppError`].
    #[must_use]
    pub fn from_digest_error(err: &DigestError) -> Self {
        Self::Validation {
            code: "digest_failed",
            detail: err.to_string(),
        }
    }

    /// Map a [`ProtectedSealError`] into an [`AppError`].
    #[must_use]
    pub fn from_protected_seal_error(err: ProtectedSealError) -> Self {
        let limitation = match err {
            ProtectedSealError::StopGate(lim) => Some(lim.as_str()),
            _ => None,
        };
        Self::CryptoProfileUnavailable {
            code: err.code(),
            limitation,
            detail: err.to_string(),
        }
    }

    /// Map a [`BundleError`] into an [`AppError`], preserving exit code `8` for stop-gated
    /// protected classes.
    #[must_use]
    pub fn from_bundle_error(err: BundleError) -> Self {
        let detail = err.to_string();
        match err {
            BundleError::CustodyProtection(seal_err) => Self::from_protected_seal_error(seal_err),
            BundleError::ProtectedPayloadRequired => Self::protected_class_stop_gate(detail),
            BundleError::StagingFailed { .. } => Self::Storage {
                code: "bundle_staging_failed",
                detail,
            },
            BundleError::TrustRootUnpinned => Self::PolicyRefused {
                code: "trust_root_unpinned",
                detail,
            },
            BundleError::TrustChainInvalid { .. } => Self::PolicyRefused {
                code: "trust_chain_invalid",
                detail,
            },
            BundleError::SignatureVerify(_) => Self::PolicyRefused {
                code: "signature_verify_failed",
                detail,
            },
            BundleError::CustodySign(_) => Self::PolicyRefused {
                code: "custody_sign_failed",
                detail,
            },
            BundleError::ExpiredMetadata { .. } => Self::PolicyRefused {
                code: "expired_metadata",
                detail,
            },
            BundleError::MonotonicityViolation { .. } => Self::PolicyRefused {
                code: "monotonicity_violation",
                detail,
            },
            BundleError::TrustFloor(ref kerr) => Self::from_kernel_error(kerr),
            BundleError::TenantBindingViolation => Self::PolicyRefused {
                code: "tenant_binding_violation",
                detail,
            },
            BundleError::SizeLimit { .. } => Self::Validation {
                code: "size_limit",
                detail,
            },
            BundleError::ArchiveFormat { .. }
            | BundleError::Header(_)
            | BundleError::PathCollision(_)
            | BundleError::NonCanonicalHeader { .. }
            | BundleError::NonLexicalOrder
            | BundleError::InvalidEntryPath { .. }
            | BundleError::UndeclaredEntry { .. }
            | BundleError::MissingEntry { .. }
            | BundleError::DigestMismatch { .. }
            | BundleError::Mcj1(_)
            | BundleError::SchemaViolation { .. }
            | BundleError::UnsupportedSchemaVersion { .. }
            | BundleError::UnsupportedBundleFormat { .. }
            | BundleError::UnknownCriticalExtension { .. }
            | BundleError::Digest(_)
            | BundleError::EvidenceValidation { .. }
            | BundleError::RoundTripMismatch { .. } => Self::Validation {
                code: "bundle_validation_failed",
                detail,
            },
            _ => Self::policy_refused("bundle_error", detail),
        }
    }

    /// Map a [`KernelError`] into an [`AppError`].
    #[must_use]
    pub fn from_kernel_error(err: &KernelError) -> Self {
        match err {
            KernelError::InvalidUtf8
            | KernelError::PlanCodec(_)
            | KernelError::Mcj1(_)
            | KernelError::UnsupportedSchemaVersion { .. }
            | KernelError::EmptyActionList
            | KernelError::DuplicateActionId(_)
            | KernelError::ConflictingConvergeTarget(_) => Self::Validation {
                code: "invalid_plan",
                detail: err.to_string(),
            },
            KernelError::InvalidQuorumThreshold | KernelError::TooManyQuorumApprovers { .. } => {
                Self::Validation {
                    code: "invalid_quorum_input",
                    detail: err.to_string(),
                }
            }
            KernelError::AnchorDigestMismatch => Self::Conflict {
                code: "anchor_digest_mismatch",
                detail: err.to_string(),
            },
            KernelError::QuorumNotMet { .. } => Self::PolicyRefused {
                code: "quorum_not_met",
                detail: err.to_string(),
            },
            KernelError::TrustFloorDowngrade { .. }
            | KernelError::AnchorEpochAhead { .. }
            | KernelError::TenantMismatch
            | KernelError::EpochExhausted
            | KernelError::EpochJumpNotPermitted { .. } => Self::PolicyRefused {
                code: "trust_floor_refused",
                detail: err.to_string(),
            },
            _ => Self::unclassified("kernel_error_unclassified", err.to_string()),
        }
    }

    /// Map an [`EvidenceError`] into an [`AppError`].
    ///
    /// Cryptographic signature failures and imported-authority refusals map to
    /// [`AppError::PolicyRefused`]; structural and schema defects map to [`AppError::Validation`].
    #[must_use]
    pub fn from_evidence_error(err: &EvidenceError) -> Self {
        match err {
            EvidenceError::SignatureVerificationFailed { .. }
            | EvidenceError::ImportedExecutionAuthorityForbidden
            | EvidenceError::OriginalSignatureFailed => Self::PolicyRefused {
                code: err.code(),
                detail: err.to_string(),
            },
            _ => Self::Validation {
                code: err.code(),
                detail: err.to_string(),
            },
        }
    }

    /// Map a [`TargetError`] from `munio-support-profiles` into an [`AppError`], preserving
    /// canonical CLI exit codes across unknown identifiers (`NotFound`), unsupported target
    /// characteristics or missing prerequisites (`PolicyRefused`), and future unrecognized
    /// variants (`Unclassified` / `GeneralError`).
    #[must_use]
    pub fn from_target_error(err: &TargetError) -> Self {
        match err {
            TargetError::UnknownCapability { .. } | TargetError::UnknownProfile { .. } => {
                Self::NotFound {
                    code: err.code(),
                    detail: err.to_string(),
                }
            }
            TargetError::UnknownOsFamily { .. }
            | TargetError::UnknownOsRelease { .. }
            | TargetError::UnknownEdition { .. }
            | TargetError::UnknownArchitecture { .. }
            | TargetError::MissingIntegrationPrerequisite { .. } => Self::PolicyRefused {
                code: err.code(),
                detail: err.to_string(),
            },
            _ => Self::unclassified(err.code(), err.to_string()),
        }
    }

    /// Stable machine-readable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Validation { code, .. }
            | Self::AuthDenied { code, .. }
            | Self::NotFound { code, .. }
            | Self::Conflict { code, .. }
            | Self::PolicyRefused { code, .. }
            | Self::CryptoProfileUnavailable { code, .. }
            | Self::Storage { code, .. }
            | Self::Unclassified { code, .. } => code,
        }
    }

    /// Optional normative stop-gate limitation identifier.
    #[must_use]
    pub const fn limitation(&self) -> Option<&'static str> {
        match self {
            Self::CryptoProfileUnavailable { limitation, .. } => *limitation,
            _ => None,
        }
    }

    /// Canonical CLI exit code corresponding to this error.
    #[must_use]
    pub const fn exit_code(&self) -> MunioExitCode {
        match self {
            Self::Validation { .. } => MunioExitCode::ValidationError,
            Self::AuthDenied { .. } => MunioExitCode::AuthDenied,
            Self::NotFound { .. } => MunioExitCode::NotFound,
            Self::Conflict { .. } => MunioExitCode::Conflict,
            Self::PolicyRefused { .. } => MunioExitCode::PolicyRefused,
            Self::CryptoProfileUnavailable { .. } => MunioExitCode::CryptoProfileUnavailable,
            Self::Storage { .. } | Self::Unclassified { .. } => MunioExitCode::GeneralError,
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation { detail, .. }
            | Self::AuthDenied { detail, .. }
            | Self::NotFound { detail, .. }
            | Self::Conflict { detail, .. }
            | Self::PolicyRefused { detail, .. }
            | Self::Storage { detail, .. }
            | Self::Unclassified { detail, .. } => f.write_str(detail),
            Self::CryptoProfileUnavailable {
                limitation: Some(lim),
                detail,
                ..
            } => write!(f, "{detail} ({lim})"),
            Self::CryptoProfileUnavailable {
                limitation: None,
                detail,
                ..
            } => f.write_str(detail),
        }
    }
}

impl std::error::Error for AppError {}

#[cfg(test)]
mod tests {
    use munio_contracts::protection::{PayloadClass, ProtectionError};
    use munio_crypto::registry::{CryptoPolicyError, EnvelopeSuite};
    use munio_crypto::verify::PolicyVerifyError;
    use munio_custody::keyset::CustodyKeysetError;
    use munio_custody::sign::CustodySignError;
    use munio_evidence::verifier::{SignatureContext, validate_evidence_schema_bytes};

    use super::*;

    #[test]
    fn error_variants_map_to_canonical_codes_and_exit_codes() {
        let validation = AppError::validation("bad_input", "invalid field");
        assert_eq!(validation.code(), "bad_input");
        assert_eq!(validation.exit_code(), MunioExitCode::ValidationError);
        assert_eq!(validation.limitation(), None);
        assert_eq!(validation.to_string(), "invalid field");

        let denied = AppError::auth_denied("authz_denied", "forbidden");
        assert_eq!(denied.code(), "authz_denied");
        assert_eq!(denied.exit_code(), MunioExitCode::AuthDenied);
        assert_eq!(denied.to_string(), "forbidden");

        let not_found = AppError::not_found("unknown_profile", "profile missing");
        assert_eq!(not_found.code(), "unknown_profile");
        assert_eq!(not_found.exit_code(), MunioExitCode::NotFound);
        assert_eq!(not_found.limitation(), None);
        assert_eq!(not_found.to_string(), "profile missing");

        let conflict = AppError::conflict("duplicate_conflict", "payload mismatch");
        assert_eq!(conflict.code(), "duplicate_conflict");
        assert_eq!(conflict.exit_code(), MunioExitCode::Conflict);
        assert_eq!(conflict.to_string(), "payload mismatch");

        let refused = AppError::policy_refused("restore_refused", "anchor missing");
        assert_eq!(refused.code(), "restore_refused");
        assert_eq!(refused.exit_code(), MunioExitCode::PolicyRefused);
        assert_eq!(refused.to_string(), "anchor missing");

        let stop_gate = AppError::protected_class_stop_gate("protected payload blocked");
        assert_eq!(stop_gate.code(), CRYPTO_PROFILE_UNAVAILABLE_CODE);
        assert_eq!(stop_gate.limitation(), Some("LIM-PROTECTED-CLASS-HQC"));
        assert_eq!(
            stop_gate.exit_code(),
            MunioExitCode::CryptoProfileUnavailable
        );
        assert!(stop_gate.to_string().contains("LIM-PROTECTED-CLASS-HQC"));

        let crypto_no_lim = AppError::crypto_profile_unavailable(None, "suite unavailable");
        assert_eq!(crypto_no_lim.code(), CRYPTO_PROFILE_UNAVAILABLE_CODE);
        assert_eq!(crypto_no_lim.limitation(), None);
        assert_eq!(crypto_no_lim.to_string(), "suite unavailable");

        let storage = AppError::storage("store_io", "disk busy");
        assert_eq!(storage.code(), "store_io");
        assert_eq!(storage.exit_code(), MunioExitCode::GeneralError);
        assert_eq!(storage.to_string(), "disk busy");

        let unclassified = AppError::unclassified("future_domain_error", "unrecognized upstream");
        assert_eq!(unclassified.code(), "future_domain_error");
        assert_eq!(unclassified.exit_code(), MunioExitCode::GeneralError);
        assert_eq!(unclassified.limitation(), None);
        assert_eq!(unclassified.to_string(), "unrecognized upstream");
    }

    #[test]
    fn domain_error_conversions_preserve_exit_semantics() -> Result<(), &'static str> {
        let digest_err = AppError::from_digest_error(&DigestError::InputTooLong);
        assert_eq!(digest_err.exit_code(), MunioExitCode::ValidationError);
        assert_eq!(digest_err.code(), "digest_failed");

        let stop = AppError::from_protected_seal_error(ProtectedSealError::StopGate(
            StopGateLimitation::ProtectedClassHqc,
        ));
        assert_eq!(stop.exit_code(), MunioExitCode::CryptoProfileUnavailable);
        assert_eq!(stop.limitation(), Some("LIM-PROTECTED-CLASS-HQC"));

        let non_stop_seal = AppError::from_protected_seal_error(ProtectedSealError::Protection(
            ProtectionError::InvalidSuite,
        ));
        assert_eq!(
            non_stop_seal.exit_code(),
            MunioExitCode::CryptoProfileUnavailable
        );
        assert_eq!(non_stop_seal.limitation(), None);

        let keyset_seal = AppError::from_protected_seal_error(ProtectedSealError::Keyset(
            CustodyKeysetError::BindingMismatch,
        ));
        assert_eq!(
            keyset_seal.exit_code(),
            MunioExitCode::CryptoProfileUnavailable
        );

        let policy_seal = AppError::from_protected_seal_error(ProtectedSealError::Policy(
            CryptoPolicyError::ProtectedClassRequiresMne3 {
                payload_class: PayloadClass::Backup,
                suite: EnvelopeSuite::Mne2X25519MlKem768,
            },
        ));
        assert_eq!(
            policy_seal.exit_code(),
            MunioExitCode::CryptoProfileUnavailable
        );

        let bundle_stop = AppError::from_bundle_error(BundleError::CustodyProtection(
            ProtectedSealError::StopGate(StopGateLimitation::ProtectedClassHqc),
        ));
        assert_eq!(
            bundle_stop.exit_code(),
            MunioExitCode::CryptoProfileUnavailable
        );
        assert_eq!(bundle_stop.limitation(), Some("LIM-PROTECTED-CLASS-HQC"));

        let bundle_prot_req = AppError::from_bundle_error(BundleError::ProtectedPayloadRequired);
        assert_eq!(
            bundle_prot_req.exit_code(),
            MunioExitCode::CryptoProfileUnavailable
        );
        assert_eq!(
            bundle_prot_req.limitation(),
            Some("LIM-PROTECTED-CLASS-HQC")
        );

        let bundle_size = AppError::from_bundle_error(BundleError::SizeLimit {
            dimension: "archive_bytes",
        });
        assert_eq!(bundle_size.exit_code(), MunioExitCode::ValidationError);
        assert_eq!(bundle_size.code(), "size_limit");

        let bundle_val =
            AppError::from_bundle_error(BundleError::ArchiveFormat { detail: "bad tar" });
        assert_eq!(bundle_val.exit_code(), MunioExitCode::ValidationError);
        assert_eq!(bundle_val.code(), "bundle_validation_failed");

        let bundle_pol =
            AppError::from_bundle_error(BundleError::TrustChainInvalid { detail: "bad sig" });
        assert_eq!(bundle_pol.exit_code(), MunioExitCode::PolicyRefused);
        assert_eq!(bundle_pol.code(), "trust_chain_invalid");

        let bundle_sig = AppError::from_bundle_error(BundleError::SignatureVerify(
            PolicyVerifyError::Policy(CryptoPolicyError::ProtectedClassRequiresMne3 {
                payload_class: PayloadClass::Backup,
                suite: EnvelopeSuite::Mne2X25519MlKem768,
            }),
        ));
        assert_eq!(bundle_sig.exit_code(), MunioExitCode::PolicyRefused);
        assert_eq!(bundle_sig.code(), "signature_verify_failed");

        let bundle_sign =
            AppError::from_bundle_error(BundleError::CustodySign(CustodySignError::Integrity));
        assert_eq!(bundle_sign.exit_code(), MunioExitCode::PolicyRefused);
        assert_eq!(bundle_sign.code(), "custody_sign_failed");

        let bundle_unpinned = AppError::from_bundle_error(BundleError::TrustRootUnpinned);
        assert_eq!(bundle_unpinned.exit_code(), MunioExitCode::PolicyRefused);
        assert_eq!(bundle_unpinned.code(), "trust_root_unpinned");

        let bundle_exp =
            AppError::from_bundle_error(BundleError::ExpiredMetadata { role: "timestamp" });
        assert_eq!(bundle_exp.exit_code(), MunioExitCode::PolicyRefused);
        assert_eq!(bundle_exp.code(), "expired_metadata");

        let bundle_mono = AppError::from_bundle_error(BundleError::MonotonicityViolation {
            detail: "regressed",
        });
        assert_eq!(bundle_mono.exit_code(), MunioExitCode::PolicyRefused);
        assert_eq!(bundle_mono.code(), "monotonicity_violation");

        let bundle_floor =
            AppError::from_bundle_error(BundleError::TrustFloor(KernelError::AnchorDigestMismatch));
        assert_eq!(bundle_floor.exit_code(), MunioExitCode::Conflict);

        let bundle_tenant = AppError::from_bundle_error(BundleError::TenantBindingViolation);
        assert_eq!(bundle_tenant.exit_code(), MunioExitCode::PolicyRefused);
        assert_eq!(bundle_tenant.code(), "tenant_binding_violation");

        let bundle_sink = AppError::from_bundle_error(BundleError::StagingFailed {
            detail: "fsync failed",
        });
        assert_eq!(bundle_sink.exit_code(), MunioExitCode::GeneralError);
        assert_eq!(bundle_sink.code(), "bundle_staging_failed");

        for plan_validation_err in [
            KernelError::InvalidUtf8,
            KernelError::PlanCodec(munio_contracts::plan::PlanCodecError::ExpectedObject),
            KernelError::Mcj1(munio_contracts::mcj1::Mcj1Error::UnexpectedEof),
            KernelError::UnsupportedSchemaVersion { found: 99 },
            KernelError::EmptyActionList,
            KernelError::DuplicateActionId("a1".to_owned()),
            KernelError::ConflictingConvergeTarget("svc:nginx".to_owned()),
        ] {
            let mapped = AppError::from_kernel_error(&plan_validation_err);
            assert_eq!(mapped.exit_code(), MunioExitCode::ValidationError);
            assert_eq!(mapped.code(), "invalid_plan");
        }

        for quorum_validation_err in [
            KernelError::InvalidQuorumThreshold,
            KernelError::TooManyQuorumApprovers { max: 8, found: 9 },
        ] {
            let mapped = AppError::from_kernel_error(&quorum_validation_err);
            assert_eq!(mapped.exit_code(), MunioExitCode::ValidationError);
            assert_eq!(mapped.code(), "invalid_quorum_input");
        }

        let k_quorum_not_met = AppError::from_kernel_error(&KernelError::QuorumNotMet {
            required: 2,
            distinct: 1,
        });
        assert_eq!(k_quorum_not_met.exit_code(), MunioExitCode::PolicyRefused);
        assert_eq!(k_quorum_not_met.code(), "quorum_not_met");

        let k_conflict = AppError::from_kernel_error(&KernelError::AnchorDigestMismatch);
        assert_eq!(k_conflict.exit_code(), MunioExitCode::Conflict);
        assert_eq!(k_conflict.code(), "anchor_digest_mismatch");

        for trust_floor_refusal in [
            KernelError::TrustFloorDowngrade {
                current: 5,
                candidate: 4,
            },
            KernelError::AnchorEpochAhead {
                anchor: 6,
                candidate: 5,
            },
            KernelError::TenantMismatch,
            KernelError::EpochExhausted,
            KernelError::EpochJumpNotPermitted {
                expected: 6,
                candidate: 8,
            },
        ] {
            let mapped = AppError::from_kernel_error(&trust_floor_refusal);
            assert_eq!(mapped.exit_code(), MunioExitCode::PolicyRefused);
            assert_eq!(mapped.code(), "trust_floor_refused");
        }

        let Err(ev_err) = validate_evidence_schema_bytes(b"not json") else {
            return Err("expected invalid evidence error");
        };
        let app_ev = AppError::from_evidence_error(&ev_err);
        assert_eq!(app_ev.exit_code(), MunioExitCode::ValidationError);
        assert_eq!(app_ev.code(), ev_err.code());

        for policy_ev in [
            EvidenceError::SignatureVerificationFailed {
                context: SignatureContext::OuterRecord,
            },
            EvidenceError::ImportedExecutionAuthorityForbidden,
            EvidenceError::OriginalSignatureFailed,
        ] {
            let mapped = AppError::from_evidence_error(&policy_ev);
            assert_eq!(mapped.exit_code(), MunioExitCode::PolicyRefused);
            assert_eq!(mapped.code(), policy_ev.code());
        }

        for not_found_target in [
            TargetError::UnknownCapability {
                capability: "CAP-X".to_owned(),
            },
            TargetError::UnknownProfile {
                profile: "SP-X".to_owned(),
            },
        ] {
            let mapped = AppError::from_target_error(&not_found_target);
            assert_eq!(mapped.exit_code(), MunioExitCode::NotFound);
            assert_eq!(mapped.code(), not_found_target.code());
            assert_eq!(mapped.to_string(), not_found_target.to_string());
        }
        for policy_target in [
            TargetError::UnknownOsFamily {
                os_family: "ios".to_owned(),
            },
            TargetError::UnknownOsRelease {
                os_family: "linux".to_owned(),
                release: "suse-15".to_owned(),
            },
            TargetError::UnknownEdition {
                os_family: "windows".to_owned(),
                edition: "home".to_owned(),
            },
            TargetError::UnknownArchitecture {
                os_family: "windows".to_owned(),
                arch: "i686".to_owned(),
            },
            TargetError::MissingIntegrationPrerequisite {
                integration: "INT-007",
                code: "missing-mdm-channel",
            },
        ] {
            let mapped = AppError::from_target_error(&policy_target);
            assert_eq!(mapped.exit_code(), MunioExitCode::PolicyRefused);
            assert_eq!(mapped.code(), policy_target.code());
            assert_eq!(mapped.to_string(), policy_target.to_string());
        }
        Ok(())
    }
}

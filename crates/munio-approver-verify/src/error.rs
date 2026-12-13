//! Typed fail-closed error surface for tenant hardware quorum verification and approval
//! ceremonies.

use core::fmt;

use munio_contracts::ids::MunioExitCode;
use munio_crypto::registry::CryptoPolicyError;
use munio_crypto::verify::VerifyError;
use munio_kernel::KernelError;

use crate::plan::CeremonyState;

/// Canonical machine error code returned when required approval hardware or a tenant-controlled
/// post-quantum component is absent (never a silent software fallback).
pub const HARDWARE_PROFILE_UNAVAILABLE_CODE: &str = "hardware_profile_unavailable";

/// Fail-closed error returned by tenant quorum subject, enrollment, plan, ceremony, and
/// verification operations.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApproverError {
    /// Subject payload failed canonical structure or field validation.
    InvalidSubject(&'static str),
    /// Approval policy failed validation (for example invalid quorum or disabled separation).
    InvalidPolicy(&'static str),
    /// Approver enrollment or snapshot failed structural validation.
    InvalidEnrollment(&'static str),
    /// Governance signature or hardware device-attestation verification failed for an enrollment
    /// or approver-set snapshot.
    EnrollmentAuthenticationFailed(&'static str),
    /// Requested ceremony lifecycle transition is not permitted from the current state.
    InvalidTransition {
        /// Current ceremony state.
        from: CeremonyState,
        /// Disallowed target ceremony state.
        to: CeremonyState,
    },
    /// Required hardware token, HSM, or tenant-controlled PQ signing component is unavailable.
    HardwareProfileUnavailable(&'static str),
    /// Independently fetched plan bytes did not match the subject's digests or tenant identity.
    PlanDigestMismatch,
    /// Recomputed subject digest did not match the expected or attested SHA-512 digest.
    SubjectDigestMismatch,
    /// Recomputed `approval_policy_digest` did not match `AuthorizationSubject`.
    PolicyDigestMismatch,
    /// Recomputed `approver_set_digest` did not match `AuthorizationSubject`.
    ApproverSetDigestMismatch,
    /// Subject timestamp validity window is not active at `now` or exceeded policy validity bounds.
    Expired {
        /// Subject issuance timestamp (seconds since Unix epoch).
        issued_at: u64,
        /// Subject expiry timestamp (seconds since Unix epoch).
        expires_at: u64,
        /// Observed trusted clock timestamp (seconds since Unix epoch).
        now: u64,
    },
    /// Current trusted execution time falls outside the plan's typed maintenance/execution window.
    OutsideExecutionWindow {
        /// Inclusive execution window start timestamp (seconds since Unix epoch).
        start_unix_secs: u64,
        /// Exclusive execution window end timestamp (seconds since Unix epoch).
        end_unix_secs: u64,
        /// Observed trusted clock timestamp (seconds since Unix epoch).
        now: u64,
    },
    /// Subject epoch regressed below the current monotonic floor.
    EpochRegression {
        /// Name of the regressed epoch field.
        field: &'static str,
        /// Minimum required epoch floor.
        required_min: u64,
        /// Observed epoch in the subject.
        found: u64,
    },
    /// The plan requester attempted to vote as an approver on their own request.
    RequesterSelfApproval,
    /// Attesting principal or composite key ID is not enrolled in the pinned snapshot.
    ApproverNotEnrolled,
    /// Attesting enrollment is revoked and cannot satisfy quorum.
    KeyRevoked,
    /// Key custody violated hardware or management-plane separation rules.
    CustodyViolation(&'static str),
    /// Fresh per-signature hardware activation (PIN and presence) was missing or invalid.
    ActivationRequired(&'static str),
    /// Ceremony consumption key `(tenant_id, ceremony_id, logical_operation, subject_digest)` was
    /// already consumed.
    ReplayDetected,
    /// Submitted attestation targeted a different subject digest, domain, or subject type.
    MixedSubject,
    /// Signed attestation canonical MCJ-1 payload was malformed or mismatched envelope bindings.
    AttestationMalformed(&'static str),
    /// Distinct verified human approvers did not meet the required quorum threshold.
    QuorumNotMet {
        /// Required distinct human approvers (`M`).
        required: usize,
        /// Observed distinct verified human approvers.
        distinct: usize,
    },
    /// Cryptographic profile, suite, or assurance-label policy refused the envelope.
    CryptoPolicy(CryptoPolicyError),
    /// Strict composite AND-signature verification failed.
    SignatureVerify(VerifyError),
    /// Signing backend failed while producing a component signature.
    SigningFailed(&'static str),
    /// Pure planning kernel quorum evaluation returned an error.
    Kernel(KernelError),
    /// Canonical MCJ-1 serialization or digest computation failed.
    CanonicalEncode(&'static str),
}

impl ApproverError {
    /// Map this error to the normative Munio CLI exit code.
    #[must_use]
    pub const fn exit_code(&self) -> MunioExitCode {
        match self {
            Self::InvalidSubject(_)
            | Self::InvalidPolicy(_)
            | Self::InvalidEnrollment(_)
            | Self::CanonicalEncode(_) => MunioExitCode::ValidationError,
            Self::InvalidTransition { .. } | Self::ReplayDetected => MunioExitCode::Conflict,
            Self::EnrollmentAuthenticationFailed(_)
            | Self::Expired { .. }
            | Self::ApproverNotEnrolled
            | Self::KeyRevoked
            | Self::ActivationRequired(_) => MunioExitCode::AuthDenied,
            Self::OutsideExecutionWindow { .. }
            | Self::RequesterSelfApproval
            | Self::CustodyViolation(_)
            | Self::QuorumNotMet { .. }
            | Self::Kernel(_) => MunioExitCode::PolicyRefused,
            Self::HardwareProfileUnavailable(_)
            | Self::PlanDigestMismatch
            | Self::SubjectDigestMismatch
            | Self::PolicyDigestMismatch
            | Self::ApproverSetDigestMismatch
            | Self::EpochRegression { .. }
            | Self::MixedSubject
            | Self::AttestationMalformed(_)
            | Self::CryptoPolicy(_)
            | Self::SignatureVerify(_)
            | Self::SigningFailed(_) => MunioExitCode::CryptoProfileUnavailable,
        }
    }

    /// Return the stable machine-readable error code when a normative code applies.
    #[must_use]
    pub const fn machine_code(&self) -> Option<&'static str> {
        match self {
            Self::HardwareProfileUnavailable(_) => Some(HARDWARE_PROFILE_UNAVAILABLE_CODE),
            _ => None,
        }
    }
}

impl fmt::Display for ApproverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSubject(reason) => write!(f, "invalid authorization subject: {reason}"),
            Self::InvalidPolicy(reason) => write!(f, "invalid approval policy: {reason}"),
            Self::InvalidEnrollment(reason) => write!(f, "invalid approver enrollment: {reason}"),
            Self::EnrollmentAuthenticationFailed(reason) => {
                write!(f, "approver enrollment authentication failed: {reason}")
            }
            Self::InvalidTransition { from, to } => write!(
                f,
                "invalid approval ceremony state transition from `{from}` to `{to}`"
            ),
            Self::HardwareProfileUnavailable(reason) => {
                write!(f, "{HARDWARE_PROFILE_UNAVAILABLE_CODE}: {reason}")
            }
            Self::PlanDigestMismatch => {
                f.write_str("independently fetched plan did not match subject digests or tenant")
            }
            Self::SubjectDigestMismatch => {
                f.write_str("authorization subject SHA-512 digest mismatch")
            }
            Self::PolicyDigestMismatch => {
                f.write_str("pinned approval policy SHA-512 digest mismatch")
            }
            Self::ApproverSetDigestMismatch => {
                f.write_str("pinned approver set snapshot SHA-512 digest mismatch")
            }
            Self::Expired {
                issued_at,
                expires_at,
                now,
            } => write!(
                f,
                "authorization subject not active at timestamp {now} (valid window [{issued_at}, {expires_at}))"
            ),
            Self::OutsideExecutionWindow {
                start_unix_secs,
                end_unix_secs,
                now,
            } => write!(
                f,
                "execution timestamp {now} is outside scheduled execution window [{start_unix_secs}, {end_unix_secs})"
            ),
            Self::EpochRegression {
                field,
                required_min,
                found,
            } => write!(
                f,
                "authorization subject epoch `{field}` regressed: found {found}, minimum required {required_min}"
            ),
            Self::RequesterSelfApproval => {
                f.write_str("requester cannot approve their own authorization subject")
            }
            Self::ApproverNotEnrolled => {
                f.write_str("approver principal or composite key ID is not enrolled")
            }
            Self::KeyRevoked => f.write_str("approver enrollment key is revoked"),
            Self::CustodyViolation(reason) => write!(f, "approver key custody violation: {reason}"),
            Self::ActivationRequired(reason) => {
                write!(f, "per-signature hardware activation required: {reason}")
            }
            Self::ReplayDetected => {
                f.write_str("authorization subject replay detected for tenant ceremony operation")
            }
            Self::MixedSubject => {
                f.write_str("attestation targets a different subject digest or subject type")
            }
            Self::AttestationMalformed(reason) => {
                write!(f, "malformed approver attestation: {reason}")
            }
            Self::QuorumNotMet { required, distinct } => write!(
                f,
                "human quorum not met: {distinct} distinct verified approver(s), required {required}"
            ),
            Self::CryptoPolicy(err) => write!(f, "cryptographic policy refusal: {err}"),
            Self::SignatureVerify(err) => write!(f, "signature verification failed: {err}"),
            Self::SigningFailed(reason) => write!(f, "signing backend failed: {reason}"),
            Self::Kernel(err) => write!(f, "kernel quorum evaluation failed: {err}"),
            Self::CanonicalEncode(reason) => write!(f, "canonical encoding failed: {reason}"),
        }
    }
}

impl core::error::Error for ApproverError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::CryptoPolicy(err) => Some(err),
            Self::SignatureVerify(err) => Some(err),
            Self::Kernel(err) => Some(err),
            Self::InvalidSubject(_)
            | Self::InvalidPolicy(_)
            | Self::InvalidEnrollment(_)
            | Self::EnrollmentAuthenticationFailed(_)
            | Self::InvalidTransition { .. }
            | Self::HardwareProfileUnavailable(_)
            | Self::PlanDigestMismatch
            | Self::SubjectDigestMismatch
            | Self::PolicyDigestMismatch
            | Self::ApproverSetDigestMismatch
            | Self::Expired { .. }
            | Self::OutsideExecutionWindow { .. }
            | Self::EpochRegression { .. }
            | Self::RequesterSelfApproval
            | Self::ApproverNotEnrolled
            | Self::KeyRevoked
            | Self::CustodyViolation(_)
            | Self::ActivationRequired(_)
            | Self::ReplayDetected
            | Self::MixedSubject
            | Self::AttestationMalformed(_)
            | Self::QuorumNotMet { .. }
            | Self::SigningFailed(_)
            | Self::CanonicalEncode(_) => None,
        }
    }
}

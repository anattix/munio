//! Pure IO-free and hash-free planning, trust-floor, and quorum kernel for Munio.
//!
//! `munio-kernel` is `#![no_std]` (with `alloc`), forbids `unsafe` code, performs zero IO,
//! and never invokes a cryptographic hash provider. Composition roots pass canonical bytes
//! returned by [`planner::compile_plan`] to `munio-crypto::digest`.
//!
//! # Example
//!
//! ```
//! use munio_contracts::ids::PrincipalId;
//! use munio_kernel::quorum::{QuorumDecision, evaluate_quorum};
//!
//! let alice = PrincipalId::parse("alice").ok();
//! let bob = PrincipalId::parse("bob").ok();
//! if let (Some(a1), Some(b), Some(a2)) = (alice.clone(), bob, alice) {
//!     let decision = evaluate_quorum(2, &[a1, b, a2]);
//!     assert_eq!(decision, Ok(QuorumDecision::Met { distinct_approvers: 2 }));
//! }
//! ```

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod authz_gate;
pub mod device_safety;
pub mod exec_state;
pub mod gate;
pub mod lease;
pub mod merge;
pub mod planner;
pub mod protection;
pub mod quorum;
pub mod trust;
pub mod window;

use alloc::string::String;
use core::fmt;

use munio_contracts::ids::format_escaped_bounded;
use munio_contracts::mcj1::Mcj1Error;
use munio_contracts::plan::PlanCodecError;

/// Deterministic error returned by `munio-kernel` decision functions.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KernelError {
    /// Input bytes were not valid UTF-8.
    InvalidUtf8,
    /// Plan decoding failed.
    PlanCodec(PlanCodecError),
    /// MCJ-1 canonicalization failed.
    Mcj1(Mcj1Error),
    /// Plan schema version is not supported.
    UnsupportedSchemaVersion {
        /// Observed schema version.
        found: i64,
    },
    /// Plan contains no actions.
    EmptyActionList,
    /// Duplicate `action_id` detected inside the plan.
    DuplicateActionId(String),
    /// Multiple `converge` actions targeted the same resource.
    ConflictingConvergeTarget(String),
    /// Candidate trust-floor epoch does not strictly advance the current floor.
    TrustFloorDowngrade {
        /// Currently persisted epoch.
        current: u64,
        /// Rejected candidate epoch.
        candidate: u64,
    },
    /// Candidate or restored epoch lags behind the independent freshness anchor.
    AnchorEpochAhead {
        /// Independent anchor epoch.
        anchor: u64,
        /// Rejected candidate epoch.
        candidate: u64,
    },
    /// Candidate checkpoint at the anchor's epoch does not match the anchor's committed digest.
    AnchorDigestMismatch,
    /// Checkpoint tenant identifier does not match the local floor or freshness anchor tenant.
    TenantMismatch,
    /// Trust-floor epoch reached the reserved `u64::MAX` sentinel or has no admissible successor;
    /// further progression requires an authenticated epoch-migration protocol.
    EpochExhausted,
    /// Candidate trust-floor epoch skipped past the single permitted checked successor epoch.
    EpochJumpNotPermitted {
        /// The exact next admissible epoch (`max_trusted + 1`, or `1` for an uninitialized tenant).
        expected: u64,
        /// Rejected candidate epoch.
        candidate: u64,
    },
    /// Quorum threshold must be at least 1.
    InvalidQuorumThreshold,
    /// Approver list exceeded the maximum bounded length.
    TooManyQuorumApprovers {
        /// Maximum permitted approver entries.
        max: usize,
        /// Observed approver slice length.
        found: usize,
    },
    /// Distinct human approvals did not satisfy the required threshold.
    QuorumNotMet {
        /// Required distinct approvers.
        required: usize,
        /// Observed distinct approvers.
        distinct: usize,
    },
}

impl fmt::Display for KernelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUtf8 => f.write_str("kernel: input bytes are not valid UTF-8"),
            Self::PlanCodec(err) => write!(f, "kernel: {err}"),
            Self::Mcj1(err) => write!(f, "kernel: {err}"),
            Self::UnsupportedSchemaVersion { found } => {
                write!(f, "kernel: unsupported plan schema_version {found}")
            }
            Self::EmptyActionList => f.write_str("kernel: plan must contain at least one action"),
            Self::DuplicateActionId(id) => {
                let safe = format_escaped_bounded(id, 64);
                write!(f, "kernel: duplicate action_id `{safe}`")
            }
            Self::ConflictingConvergeTarget(t) => {
                let safe = format_escaped_bounded(t, 64);
                write!(f, "kernel: conflicting converge actions on target `{safe}`")
            }
            Self::TrustFloorDowngrade { current, candidate } => write!(
                f,
                "kernel: trust-floor downgrade refused (current={current}, candidate={candidate})"
            ),
            Self::AnchorEpochAhead { anchor, candidate } => write!(
                f,
                "kernel: candidate epoch {candidate} lags behind freshness anchor {anchor}"
            ),
            Self::AnchorDigestMismatch => f.write_str(
                "kernel: candidate checkpoint digest does not match freshness anchor at equal epoch",
            ),
            Self::TenantMismatch => {
                f.write_str("kernel: checkpoint tenant_id does not match current floor or anchor")
            }
            Self::EpochExhausted => f.write_str(
                "kernel: trust-floor epoch space exhausted (authenticated migration required)",
            ),
            Self::EpochJumpNotPermitted {
                expected,
                candidate,
            } => write!(
                f,
                "kernel: trust-floor epoch jump {candidate} not permitted (expected {expected})"
            ),
            Self::InvalidQuorumThreshold => {
                f.write_str("kernel: quorum threshold must be at least 1")
            }
            Self::TooManyQuorumApprovers { max, found } => {
                write!(
                    f,
                    "kernel: approver list length {found} exceeds maximum bound {max}"
                )
            }
            Self::QuorumNotMet { required, distinct } => {
                write!(
                    f,
                    "kernel: quorum not met ({distinct}/{required} distinct approvers)"
                )
            }
        }
    }
}

impl core::error::Error for KernelError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::PlanCodec(err) => Some(err),
            Self::Mcj1(err) => Some(err),
            Self::InvalidUtf8
            | Self::UnsupportedSchemaVersion { .. }
            | Self::EmptyActionList
            | Self::DuplicateActionId(_)
            | Self::ConflictingConvergeTarget(_)
            | Self::TrustFloorDowngrade { .. }
            | Self::AnchorEpochAhead { .. }
            | Self::AnchorDigestMismatch
            | Self::TenantMismatch
            | Self::EpochExhausted
            | Self::EpochJumpNotPermitted { .. }
            | Self::InvalidQuorumThreshold
            | Self::TooManyQuorumApprovers { .. }
            | Self::QuorumNotMet { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;
    use alloc::format;

    use super::*;

    fn variant_tag(err: &KernelError) -> &'static str {
        match err {
            KernelError::InvalidUtf8 => "InvalidUtf8",
            KernelError::PlanCodec(_) => "PlanCodec",
            KernelError::Mcj1(_) => "Mcj1",
            KernelError::UnsupportedSchemaVersion { .. } => "UnsupportedSchemaVersion",
            KernelError::EmptyActionList => "EmptyActionList",
            KernelError::DuplicateActionId(_) => "DuplicateActionId",
            KernelError::ConflictingConvergeTarget(_) => "ConflictingConvergeTarget",
            KernelError::TrustFloorDowngrade { .. } => "TrustFloorDowngrade",
            KernelError::AnchorEpochAhead { .. } => "AnchorEpochAhead",
            KernelError::AnchorDigestMismatch => "AnchorDigestMismatch",
            KernelError::TenantMismatch => "TenantMismatch",
            KernelError::EpochExhausted => "EpochExhausted",
            KernelError::EpochJumpNotPermitted { .. } => "EpochJumpNotPermitted",
            KernelError::InvalidQuorumThreshold => "InvalidQuorumThreshold",
            KernelError::TooManyQuorumApprovers { .. } => "TooManyQuorumApprovers",
            KernelError::QuorumNotMet { .. } => "QuorumNotMet",
        }
    }

    #[test]
    fn kernel_error_display_covers_all_variants_and_escapes_untrusted_text() {
        let variants = [
            KernelError::InvalidUtf8,
            KernelError::PlanCodec(PlanCodecError::ExpectedObject),
            KernelError::Mcj1(Mcj1Error::TrailingData),
            KernelError::UnsupportedSchemaVersion { found: 9 },
            KernelError::EmptyActionList,
            KernelError::DuplicateActionId(String::from("a\x1b[31m")),
            KernelError::ConflictingConvergeTarget(String::from("pkg:x\r\n")),
            KernelError::TrustFloorDowngrade {
                current: 5,
                candidate: 4,
            },
            KernelError::AnchorEpochAhead {
                anchor: 7,
                candidate: 6,
            },
            KernelError::AnchorDigestMismatch,
            KernelError::TenantMismatch,
            KernelError::EpochExhausted,
            KernelError::EpochJumpNotPermitted {
                expected: 2,
                candidate: 99,
            },
            KernelError::InvalidQuorumThreshold,
            KernelError::TooManyQuorumApprovers {
                max: 1024,
                found: 1025,
            },
            KernelError::QuorumNotMet {
                required: 2,
                distinct: 1,
            },
        ];
        let mut seen = BTreeSet::new();
        for err in &variants {
            assert!(seen.insert(variant_tag(err)));
            let rendered = format!("{err}");
            assert!(rendered.starts_with("kernel:"));
            assert!(!rendered.contains('\x1b'));
            assert!(!rendered.contains('\r'));
            let has_source = matches!(err, KernelError::PlanCodec(_) | KernelError::Mcj1(_));
            assert_eq!(core::error::Error::source(err).is_some(), has_source);
        }
        assert_eq!(seen.len(), 16);
    }
}

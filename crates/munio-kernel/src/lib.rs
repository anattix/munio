//! Pure IO-free and hash-free planning, trust-floor, and quorum kernel for Munio.
//!
//! `munio-kernel` is `#![no_std]` (with `alloc`), forbids `unsafe` code, performs zero IO,
//! and never invokes a cryptographic hash provider. Composition roots pass canonical bytes
//! returned by [`planner::compile_plan`] to `munio-crypto::digest`.
//!
//! # Example
//!
//! ```
//! use munio_kernel::quorum::{QuorumDecision, evaluate_quorum};
//!
//! let decision = evaluate_quorum(2, &["alice", "bob", "alice"]);
//! assert_eq!(decision, Ok(QuorumDecision::Met { distinct_approvers: 2 }));
//! ```

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod planner;
pub mod quorum;
pub mod trust;

use alloc::string::String;
use core::fmt;

use munio_contracts::mcj1::Mcj1Error;
use munio_contracts::plan::PlanCodecError;

/// Deterministic error returned by `munio-kernel` decision functions.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// Quorum threshold must be at least 1.
    InvalidQuorumThreshold,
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
            Self::DuplicateActionId(id) => write!(f, "kernel: duplicate action_id `{id}`"),
            Self::ConflictingConvergeTarget(t) => {
                write!(f, "kernel: conflicting converge actions on target `{t}`")
            }
            Self::TrustFloorDowngrade { current, candidate } => write!(
                f,
                "kernel: trust-floor downgrade refused (current={current}, candidate={candidate})"
            ),
            Self::AnchorEpochAhead { anchor, candidate } => write!(
                f,
                "kernel: candidate epoch {candidate} lags behind freshness anchor {anchor}"
            ),
            Self::InvalidQuorumThreshold => {
                f.write_str("kernel: quorum threshold must be at least 1")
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

//! Mode-neutral application use-case orchestration and protected-origin boundaries for Munio.
//!
//! `munio-app` composes pure domain crates (`munio-contracts`, `munio-kernel`, `munio-evidence`,
//! `munio-support-profiles`, `munio-authz`, `munio-crypto`, `munio-bundle`, and `munio-custody`)
//! over storage-neutral ports with zero filesystem, database, network, trust-anchor, or approver
//! runtime dependencies.

#![forbid(unsafe_code)]

pub mod bundle;
pub mod capability;
pub mod error;
pub mod evidence;
pub mod plan;
pub mod protection;
pub mod trust;

pub use error::AppError;

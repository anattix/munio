//! Named support-profile register and total deterministic capability resolver.
//!
//! `munio-support-profiles` is `#![no_std]` (with `alloc`), forbids `unsafe` code, and depends
//! only on `munio-contracts`. Every `(capability, mode, support_profile)` triple resolves
//! deterministically to exactly one outcome with zero silent no-ops. See
//! `docs/decisions/0008-support-profiles.md` for the full profile register, precedence rules,
//! wire limit identifiers, and CLI exit-code contract.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod register;
pub mod resolver;
pub mod table;

//! Evidence 0.2 five-profile verifier, lossless legacy 0.1 adapter, and pinned OCSF 1.10.0 projections.
//!
//! `munio-evidence` is `#![no_std]` (with `alloc`), forbids `unsafe` code, and depends only on
//! `munio-contracts` and `munio-crypto`. Integrity checks and deterministic legacy record
//! identifiers use the built-in pure-Rust FIPS 180-4 SHA-256 implementation
//! (`munio_crypto::digest::sha256`), keeping this crate portable across native and
//! `wasm32-unknown-unknown` targets without caller-injected hash callbacks.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod base64;
pub mod ocsf;
pub mod verifier;

/// Current emitted Munio evidence schema version.
pub const EVIDENCE_SCHEMA_VERSION: &str = "0.2";

/// Read-only legacy compliance evidence schema version.
pub const LEGACY_SCHEMA_VERSION: &str = "0.1";

/// Pinned OCSF schema version used for evidence projections.
pub const OCSF_SCHEMA_VERSION: &str = "1.10.0";

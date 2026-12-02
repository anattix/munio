//! Pure-Rust cryptographic digest primitives and domain-separated hash helpers for Munio.
//!
//! `munio-crypto` is `#![no_std]`, forbids `unsafe` code, and implements FIPS 180-4
//! (SHA-256, SHA-512) and FIPS 202 (SHA3-512) without external C FFI dependencies.
//!
//! # Example
//!
//! ```
//! use munio_crypto::digest::{digest_cas_object, sha256};
//!
//! let empty = sha256(b"");
//! assert_eq!(
//!     empty.to_hex(),
//!     "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
//! );
//! let cas = digest_cas_object(b"hello");
//! assert_ne!(cas, sha256(b"hello"));
//! ```

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate alloc;

pub mod digest;
mod sha256;
mod sha3;
mod sha512;

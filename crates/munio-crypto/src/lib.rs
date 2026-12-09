//! Pure-Rust cryptographic digest primitives and domain-separated hash helpers for Munio.
//!
//! `munio-crypto` is `#![no_std]`, forbids `unsafe` code, and provides a provisional pure-Rust
//! implementation of the SHA-256, SHA-512 (FIPS 180-4 algorithms), and SHA3-512 (FIPS 202
//! algorithm) specifications without external C FFI dependencies. This provisional backend is
//! **not CMVP-validated** and precedes formal cryptographic provider ratification under RFC-0002.
//!
//! # Example
//!
//! ```
//! use munio_crypto::digest::{DigestError, try_digest_cas_object, try_sha256};
//!
//! # fn main() -> Result<(), DigestError> {
//! let empty = try_sha256(b"")?;
//! assert_eq!(
//!     empty.to_hex(),
//!     "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
//! );
//! let cas = try_digest_cas_object(b"hello")?;
//! assert_ne!(cas, try_sha256(b"hello")?);
//! # Ok(())
//! # }
//! ```

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate alloc;

pub mod digest;
mod sha256;
mod sha3;
mod sha512;

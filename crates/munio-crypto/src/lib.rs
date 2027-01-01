//! Pure-Rust public cryptographic primitives, closed suite registry, role boundaries,
//! and strict AND-signature verification for Munio.
//!
//! `munio-crypto` is `#![no_std]` (with `alloc`), forbids `unsafe` code, and provides pure-Rust
//! digest primitives (SHA-256, SHA-384, SHA-512, SHA3-512), RFC 2104 `HMAC-SHA-256` and RFC 8018
//! `PBKDF2-HMAC-SHA-256`, best-effort secret scrubbing and constant-time comparison helpers, the
//! closed cryptographic profile and suite registry, the closed 19-role crypto boundary matrix, and
//! strict AND-verification of composite co-signatures with zero external C FFI dependencies. This
//! provisional digest and KDF backend is **not CMVP-validated**.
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

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod digest;
pub mod kdf;
pub mod registry;
pub mod roles;
pub mod scrub;
mod sha256;
mod sha3;
mod sha512;
pub mod verify;

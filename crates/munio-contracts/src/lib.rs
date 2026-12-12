//! Canonical domain models, MCJ-1 JSON canonicalizer, digest types, and IO-free port traits.
//!
//! `munio-contracts` is `#![no_std]` (with `alloc`), forbids `unsafe` code, and performs no IO
//! or cryptographic hashing.
//!
//! # Example
//!
//! ```
//! use munio_contracts::mcj1;
//!
//! let canonical = mcj1::canonicalize(r#"{"b": 1, "a": 2}"#);
//! assert_eq!(canonical.as_deref(), Ok(r#"{"a":2,"b":1}"#));
//! ```

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod authz;
pub mod digest;
pub mod envelope_frame;
pub mod ids;
pub mod mcj1;
pub mod mnb1_header;
pub mod plan;
pub mod ports;
pub mod protection;
pub mod tenancy;

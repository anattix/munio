//! Pure-Rust cryptographic custody boundary for Munio.
//!
//! `munio-custody` is `#![no_std]` (with `alloc`), forbids `unsafe` code, and is the sole
//! workspace crate authorized to enable `munio-contracts/custody-seal-gate` and construct typed
//! `Sealed<C>` protected-payload carriers. It provides:
//!
//! - redacted, scrub-on-drop secret buffers and constant-time equality ([`secret`]),
//! - pure-Rust RFC 2104 HMAC and RFC 5869 HKDF over SHA-512 and SHA-384 ([`kdf`]),
//! - the MNE-01 hybrid KEM combiner, CNSA 2.0 application envelope key schedule, non-`Clone`
//!   monotonic sender nonce sequencer, confirmation MACs, and authenticated chunked sealing and
//!   opening ([`mne`]),
//! - tenant-scoped recipient key-set custody storage ([`keyset`]),
//! - composite co-signature signing adapters compatible with `munio-crypto` strict AND verification
//!   ([`sign`]), and
//! - the protected-payload sealing boundary with the fail-closed production HQC stop gate
//!   ([`protection`]).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(all(feature = "scrub-observer", not(debug_assertions), not(test)))]
compile_error!(
    "munio-custody feature `scrub-observer` is test-only instrumentation and must not be enabled in release builds"
);
#[cfg(any(test, feature = "scrub-observer"))]
extern crate std;

pub mod kdf;
pub mod keyset;
pub mod mne;
pub mod protection;
pub mod secret;
pub mod sign;

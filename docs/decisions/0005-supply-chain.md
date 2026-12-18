# ADR-0005: Dependency, Native-Code, License, and Patent Gates

- **Status:** Ratified
- **Owner:** `supply-chain`
- **Decision ID:** `ADR-0005`

## Decision

All Munio crates are licensed `Apache-2.0`. Supply-chain admission enforces:

1. **`deny.toml` (`cargo deny --all-features check`):** bans unapproved C `-sys` crates and
   `ring`, enforces `unsound = "all"`, `unmaintained = "all"`, `multiple-versions = "deny"`,
   `unused-allowed-license = "deny"`, and PackageSpec `crate` table bans with non-empty reasons.
2. **`cargo-vet` (`supply-chain/`):** every third-party crate version must have a reviewed
   audit or bounded exception; no blanket auto-exemption.
3. **Legal & FTO Register (`governance/legal-register.toml`):** license admission (`LIC-001`
   for `Unicode-3.0`), compliance pack content admission (`LEGAL-PACK-001`), and per-capability
   FTO clearance (`FTO-000` permanent Tanium linear-chain exclusion) require `legal` sign-off
   backed by `qualified-advice`.
4. **Cryptography (`RFC-0002`):** no production network artifact ships before `RFC-0002`
   accepts the per-role cryptography provider family. For the offline foundational digest
   crate (`munio-crypto`) and custody KDF/MAC primitives (`munio-custody`), Munio
   intentionally ships zero-dependency, `#![forbid(unsafe_code)]` pure-Rust implementations
   of SHA-256, SHA-384, SHA-512 (FIPS 180-4), SHA3-512 (FIPS 202), RFC 2104
   HMAC-SHA-384/512, and RFC 5869 HKDF-SHA-384/512 to keep the core dependency graph minimal
   and hermetic prior to `RFC-0002` provider-family ratification.
   - **Non-validation notice:** these primitives are explicitly documented as
     **non-CMVP-validated**; profile and suite identifiers (including FIPS and CNSA 2.0
     labels) encode protocol selection policy only and do **not** imply FIPS 140-3/CMVP
     validation or CNSA 2.0 deployment qualification.
   - **Compensating verification controls (owners: `supply-chain`, `security`):**
     - NIST FIPS 180-4/202 short, long (1,000,000 `'a'`), block/rate-boundary, streaming,
       and SHAVS/SHA3VS-procedure iterated-hash regression vectors for SHA-256, SHA-384,
       SHA-512, and SHA3-512;
     - RFC 4231 HMAC-SHA-384/512 Test Cases 1–7 (including 128-bit truncation in Test Case
       5) and RFC 5869 multi-block + `255 * HashLen` HKDF-SHA-384/512 vectors;
     - Randomized differential corpora cross-checked against OpenSSL (`hashlib`/`hmac`)
       covering digest, HMAC, and HKDF primitives, enforced by
       `[gates.crypto_differential_vectors]` and zero-surviving-mutant gates in
       `ci/gates.toml`;
     - Mandatory independent cryptographic review or `RFC-0002` backend replacement (such as
       audited RustCrypto providers or hardware-backed FIPS modules governed by `RFC-0002`
       and `cargo-vet`) by **2027-06-01**.
   - **Accepted interim secret-erasure risk (owners: `supply-chain`, `security`):** because
     `munio-crypto` and `munio-custody` enforce `#![forbid(unsafe_code)]`, in-memory secret
     scrubbing (`scrub_bytes` / `fill(0)` + `core::hint::black_box`) is **best-effort only**
     and provides no compiler guarantee against dead-store elimination, stack spills, or
     register copies (including by-value secret returns such as `SecretBytes<N>`). This
     interim limitation is explicitly accepted until the **2027-06-01** `RFC-0002` review /
     migration to an audited zeroization crate or hardware-backed custody module.
5. **Bounded OS-FFI and OS-CSPRNG admission (`trust-anchor-unix-dirfd-os-ffi-exemptions`):** to
   enforce descriptor-anchored Unix custody (`openat`, `mkdirat`, `statat`, `renameat`, `linkat`,
   `unlinkat`, `fstat`, `fsync`, `geteuid`) and OS CSPRNG freshness nonces without mutable
   `/dev/urandom` path lookups inside `munio-trust-anchor` while keeping `#![forbid(unsafe_code)]`
   across every Munio crate, `rustix 1.1.6` (`default-features = false`, features `fs`, `process`,
   `std`, `use-libc`), `getrandom 0.4.4`, and their eight exact-version transitive entries in
   `Cargo.lock` (`bitflags 2.13.2`, `cfg-if 1.0.5`, `errno 0.3.15`, `libc 0.2.191`,
   `linux-raw-sys 0.12.1`, `r-efi 7.2.0`, `windows-link 0.2.1`, `windows-sys 0.61.2`) are
   admitted under bounded `safe-to-deploy` `cargo-vet` exemptions in `supply-chain/config.toml`
   and tracked in `governance/exceptions.toml` under `trust-anchor-unix-dirfd-os-ffi-exemptions`
   (owner: `supply-chain`, review deadline: **2027-03-07**). All ten crates remain subject to
   `cargo deny --locked --offline --all-features check`, `Cargo.lock` hash pinning,
   `xtask policy-check` `vet_exemptions` reconciliation, and `xtask` dependency firewalls until
   replaced by independent audits or vetted upstream audit imports.

## Alternatives Considered

- Broad license allowlist copying unused SPDX IDs: rejected (`unused-allowed-license = "deny"`).
- Heuristic keyword FTO scans: rejected (cannot substitute for qualified counsel).

## Migration & Rollback

Any unapproved dependency, advisory regression, or expired exception blocks release until
remediated or explicitly dispositioned by `security` / `supply-chain`.

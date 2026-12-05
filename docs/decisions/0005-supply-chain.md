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
   crate (`munio-crypto`), Munio intentionally ships zero-dependency, `#![forbid(unsafe_code)]`
   pure-Rust implementations of SHA-256, SHA-512 (FIPS 180-4), and SHA3-512 (FIPS 202) to
   keep the core dependency graph minimal and hermetic prior to `RFC-0002` provider-family
   ratification. These primitives are explicitly documented as non-CMVP-validated, are verified
   against NIST FIPS 180-4/202 short, long (1,000,000 `'a'`), block/rate-boundary, streaming,
   and SHAVS/SHA3VS-procedure iterated-hash regression vectors (self-seeded, cross-verified
   against FIPS 180-4 / FIPS 202 reference implementations), plus a randomized differential
   corpus cross-checked against OpenSSL (`hashlib`), and carry a zero-surviving-mutant gate
   in `ci/gates.toml`. Any future migration to an externally audited provider crate (such as
   RustCrypto `sha2`/`sha3`) or hardware-backed FIPS module is governed by `RFC-0002` and
   `cargo-vet`, with a mandatory independent cryptographic review or `RFC-0002` backend
   replacement review date of **2027-06-01**.

## Alternatives Considered

- Broad license allowlist copying unused SPDX IDs: rejected (`unused-allowed-license = "deny"`).
- Heuristic keyword FTO scans: rejected (cannot substitute for qualified counsel).

## Migration & Rollback

Any unapproved dependency, advisory regression, or expired exception blocks release until
remediated or explicitly dispositioned by `security` / `supply-chain`.

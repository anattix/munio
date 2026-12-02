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
   accepts the per-role cryptography provider family.

## Alternatives Considered

- Broad license allowlist copying unused SPDX IDs: rejected (`unused-allowed-license = "deny"`).
- Heuristic keyword FTO scans: rejected (cannot substitute for qualified counsel).

## Migration & Rollback

Any unapproved dependency, advisory regression, or expired exception blocks release until
remediated or explicitly dispositioned by `security` / `supply-chain`.

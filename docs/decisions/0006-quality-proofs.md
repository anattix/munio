# ADR-0006: Executable Quality Gates and Bounded Formal Verification

- **Status:** Ratified
- **Owner:** `lead`
- **Decision ID:** `ADR-0006`

## Decision

Quality assurance is enforced through executable Rust gates in `xtask` and `ci/gates.toml`:

- **Bootstrap Decision Scope (`coverage.xtask_decisions`):** `xtask/src/policy.rs`,
  `xtask/src/hygiene.rs`, and `xtask/src/evidence.rs` each require `>= 95%` line coverage
  (`cargo-llvm-cov`) and `0` surviving viable non-equivalent mutants (`cargo-mutants`).
- **Bootstrap Glue Scope (`coverage.xtask_glue`):** `xtask/src/quality.rs`, `xtask/src/main.rs`,
  and `xtask/src/lib.rs` remain in all-files coverage reports and contain no decision logic
  (`hygiene-glue-ownership`).
- **Formal Verification:** 39 bounded `Kani` harnesses land alongside their owning functions in
  `munio-contracts` and `munio-kernel` (starting Wave 0), plus 1 unbounded `Verus` refinement
  obligation (`V-1`) in a separate workspace (`proofs/munio-verus-trust-floor`) at Wave 5.

## Alternatives Considered

- Unit tests alone without mutation or formal bounds: rejected for security-critical parsers
  and trust-floor monotonicity.
- Whole-product formalization: rejected as impractical across OS FFI and database adapters.

## Migration & Rollback

Tool outages, empty test sets, or timed-out required proofs fail closed as `blocked` and are
never coerced into a pass.

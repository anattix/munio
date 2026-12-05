# ADR-0006: Executable Quality Gates and Bounded Formal Verification

- **Status:** Ratified
- **Owner:** `lead`
- **Decision ID:** `ADR-0006`

## Decision

Quality assurance is enforced through executable Rust gates in `xtask` and `ci/gates.toml`:

- **Task Decision Scope (`coverage.xtask_decisions`):** `xtask/src/policy.rs`,
  `xtask/src/hygiene.rs`, and `xtask/src/evidence.rs` each require `>= 95%` line coverage
  (`cargo-llvm-cov`) and `0` surviving viable non-equivalent mutants (`cargo-mutants`).
- **Core Decision Scope (`coverage.core_decisions`):** All core domain, cryptographic primitive,
  canonicalization, planner, quorum, and trust-floor decision files (`munio-contracts`,
  `munio-crypto` including `sha256.rs`/`sha512.rs`/`sha3.rs`, and `munio-kernel`) require
  `>= 95%` line coverage and `0` surviving viable non-equivalent mutants.
- **CLI Surface Scope (`coverage.cli_surface`):** `crates/munio-cli/src/lib.rs` requires `>= 90%`
  line coverage; process/stdio glue relies on integration tests rather than mutation testing.
- **Task Glue Scope (`coverage.xtask_glue`):** `xtask/src/quality.rs`, `xtask/src/main.rs`,
  and `xtask/src/lib.rs` remain in all-files coverage reports and contain no decision logic
  (`hygiene-glue-ownership`).
- **Formal Verification (`gates.kani_proofs`):** Bounded `Kani` harnesses land alongside their
  owning functions in `munio-contracts` and `munio-kernel` and are enumerated explicitly in
  `ci/gates.toml`. `xtask` executes each harness individually with the declared solver (`cadical`)
  under an enforced per-harness wall-clock timeout, failing closed as `blocked` on timeout or
  resource exhaustion. Unbounded `Verus` refinement obligations live in a dedicated proof workspace
  (`proofs/munio-verus-trust-floor`).

## Alternatives Considered

- Unit tests alone without mutation or formal bounds: rejected for security-critical parsers
  and trust-floor monotonicity.
- Whole-product formalization: rejected as impractical across OS FFI and database adapters.

## Migration & Rollback

Tool outages, empty test sets, or timed-out required proofs fail closed as `blocked` and are
never coerced into a pass.

# ADR-0006: Executable Quality Gates and Bounded Formal Verification

- **Status:** Ratified
- **Owner:** `lead`
- **Decision ID:** `ADR-0006`

## Decision

Quality assurance is enforced through executable Rust gates in `xtask` and `ci/gates.toml`:

- **Task Decision Scope (`coverage.xtask_decisions`):** `xtask/src/cli.rs`,
  `xtask/src/policy/` (`mod.rs`, `workflow.rs`, `matrix.rs`, `rust_lexer.rs`, `custody_seal.rs`,
  `cargo_config.rs`, `unsafe_boundary.rs`), `xtask/src/hygiene/` (`mod.rs`, `budget.rs`,
  `policy.rs`, `markup.rs`, `normalize.rs`, `ratios.rs`, `encoded.rs`, `lifetimes.rs`,
  `matching.rs`, `git.rs`), `xtask/src/evidence.rs`, `xtask/src/mutants.rs`, and
  `xtask/src/supervisor.rs` each require `>= 95%` line coverage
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
  under an enforced per-harness wall-clock timeout, process-group teardown, and Linux per-process
  address-space memory ceiling (`ulimit -v` / `harness_memory_limit_bytes`), failing closed as
  `blocked` on timeout or resource exhaustion. Process-group teardown contains descendants that
  remain in the supervisor's process group; descendants calling `setsid()`/`setpgid()` escape
  group-directed teardown, and the Linux `ulimit -v` ceiling bounds each individual process's
  virtual address space rather than aggregate cgroup memory. Unbounded `Verus` refinement
  obligations will live in a dedicated proof workspace (`proofs/munio-verus-trust-floor`) when
  unbounded refinement proofs are introduced.

## Amendments

- **2026-12-05:** Preserved the full-platform 39-harness formal verification target across all
  planned security-critical subsystems; the initial core crates ship the bounded `Kani`
  harnesses enumerated in `ci/gates.toml`, with remaining harnesses landing alongside each
  subsequent vertical slice. Added mandatory per-harness process-group isolation and Linux
  address-space memory ceiling enforcement in `xtask` so solver descendants cannot outlive timeout
  or exhaust runner memory.
- **2026-12-07:** Added fail-closed target-file pull request mutation planning and digest-bound
  shard worker verification in `xtask/src/mutants.rs` (`xtask verify-mutants --plan` /
  `--plan-file` / `--expected-plan-digest`). The planner produces one canonical SHA-256-digested
  plan bound to `HEAD`: pull requests that modify only declared non-`xtask` mutation target files
  (plus explicitly allowlisted inert prose/editor paths) run full-file `cargo-mutants -f <target>`
  sweeps over the changed target files without `--in-diff` (so inline `#[cfg(test)]` edits still
  verify every production mutant in the changed target file); pull requests that modify only
  explicitly allowlisted inert paths emit an explicit `skip` plan validated by the aggregator job;
  and any dirty working tree, Git failure, empty diff, or non-inert file change fails closed to a
  full-workspace sweep. Shard workers verify the plan digest, schema, `HEAD`, clean tree, shard
  membership, and `ci/gates.toml` targets without local fallback. Pushes to `main` and nightly
  scheduled CI runs unconditionally execute the full-workspace mutation sweep.
- **2026-12-09:** Expanded scoped pull-request mutation planning from changed files to
  package-complete target selection. When a pull request touches only declared non-`xtask`
  mutation target files (plus explicitly allowlisted inert paths), `xtask/src/mutants.rs` resolves
  each changed target to its owning workspace package from root `Cargo.toml` (`[workspace].members`)
  and includes every declared mutation target file in each touched package in canonical
  `ci/gates.toml` order. This closes intra-package test-edit gaps where tests in one declared file
  kill mutants in a sibling file of the same crate; shard workers enforce the same package-complete
  invariant before executing `cargo mutants`. Cross-package test coupling remains covered by the
  unconditional full-workspace mutation sweep on `main` pushes and nightly scheduled CI runs.
- **2026-12-09 (MCJ-1 Unicode proof bounds):** Added bounded `Kani` harnesses in
  `munio_contracts::mcj1::kani_proofs` covering canonicalization-critical Unicode behavior without
  altering MCJ-1 depth (`MCJ1_MAX_DEPTH`), node (`MCJ1_MAX_NODES`), or string-byte
  (`MCJ1_MAX_STRING_BYTES`) limits:
  - `mcj1_utf16_code_unit_order_char_pairs` (`#[kani::unwind(6)]`): all symbolic Unicode scalar
    pairs `(char, char)` across BMP and supplementary planes, verified against an independent
    UTF-16 code-unit encoder and RFC 8785 §3.2.3 ordering inversion (`U+10000..=U+10FFFF` before
    `U+E000..=U+FFFF`).
  - `mcj1_canonical_string_escape_roundtrip_arbitrary_scalar` (`#[kani::unwind(5)]`): every
    symbolic Unicode scalar `char` encoded via `write_canonical_char` (emitting zero raw control
    bytes `< 0x20`) and round-tripped back through `parse_escape_bytes` (for escaped scalars) or
    UTF-8 scalar decoding (for unescaped scalars).
  - `mcj1_surrogate_pair_unicode_escape_decoding` (`#[kani::unwind(4)]`): one- or two-escape
    `\uXXXX` / `\uXXXX\uYYYY` sequences over all symbolic `(u16, u16)` code-unit pairs and
    upper/lowercase hex encodings decoded via `parse_escape_bytes`, verifying exact supplementary
    scalar decoding for valid surrogate pairs and fail-closed `Mcj1Error::InvalidEscape` rejection
    of lone high, lone low, and mismatched surrogate sequences.
- **2026-12-09 (Production-Only Line Coverage Floors):** Hardened `cargo xtask verify-coverage`
  (`xtask/src/quality.rs`, `xtask/src/evidence.rs`) to evaluate every per-file coverage floor in
  `ci/gates.toml` (`[coverage.xtask_decisions]`, `[coverage.core_decisions]`,
  `[coverage.cli_surface]`, and any future `[coverage.*]` section with a numeric floor) strictly
  over **production (non-test) lines**. `xtask` runs `cargo llvm-cov --workspace --locked --json`
  (emitting per-file `segments` alongside `summary.lines`), reconstructs deduplicated physical
  mapped and covered lines from `segments` using exact LLVM 23.1.5 `LineCoverageStats` semantics
  (including wrapped counted gap segments and separate region-entry line mapping matching
  `llvm-cov show` / `lcov`), enforces structural consistency against `summary.lines` (bounding
  reconstructed line counts by `summary.lines.count` and `1_000_000`, rejecting stripped/empty
  `segments`, zero-hit polarity contradictions, unsorted or non-positive segment coordinates, and
  mapped lines past EOF), loads each declared coverage target through repository-root-confined
  source reading (rejecting path traversal, absolute paths, symlinks, non-regular files, concurrent
  inode replacement on Unix through device/inode parity, and oversized/non-UTF-8 files), classifies each source file's lines with a
  linear-time, depth-bounded, fail-closed Rust lexical and attribute classifier (covering labeled
  blocks and loops, balanced generic angle lists in turbofish/qualified paths/item headers/type
  fields, and `#[cfg(...)]` / `#![cfg(...)]` / `#[test]` scoping), and excludes lines belonging
  strictly to `#[test]` / `#[*::test]` items or `#[cfg(...)]` / `#![cfg(...)]` predicates that
  evaluate to false under Kleene three-valued logic when `test` is disabled (such as
  `#[cfg(test)]`, `#[cfg(all(test, ...))]`, `#[cfg(not(not(test)))]`, and `#[cfg(false)]`). Shared
  production predicates that compile in non-test builds (such as `#[cfg(not(test))]`,
  `#[cfg(any(unix, test))]`, `#[cfg(any(windows, test))]`, `#[cfg(true)]`), runtime `cfg!(...)`
  expressions, and any source line containing both production and test-only tokens remain counted
  as production code so production lines can never be silently dropped. Malformed or ambiguous
  constructs — including unsupported `#[cfg(...)]` syntax or combinators, `#[cfg_attr(...)]`
  conditionally applying `cfg`/`cfg_attr`/`test`, unsupported labeled targets or block-expression
  continuations, unclosed generic angle brackets, nesting depth overflow, dangling attributes,
  unterminated items/literals/comments, and unbalanced delimiters — fail closed.
- **2026-12-10 (Mutation Shard and Timeout Scaling):** Raised default round-robin mutation shard
  counts in `xtask/src/cli.rs` from `4` to `8` for scoped pull-request plans and from `12` to `24`
  for full-workspace plans, increased the `cargo mutants --timeout` ceiling in
  `xtask/src/mutants.rs` (`DEFAULT_MUTANTS_TIMEOUT_SECONDS`) from `60` to `120` seconds so the
  unmutated workspace baseline has reliable headroom on standard 4-vCPU runners while infinite-loop
  mutants still fail closed, and raised the `mutation-shards` job `timeout-minutes` in
  `.github/workflows/ci.yml` from `35` to `60`. No mutation targets, digest checks, or zero-missed
  / zero-timeout gates are relaxed.
- **2026-12-14 (Multi-Crate Mutation Timeout & Full-Sweep Shard Scaling):** Raised
  `DEFAULT_MUTANTS_TIMEOUT_SECONDS` in `xtask/src/mutants.rs` from `120` to `300` seconds and
  raised `DEFAULT_FULL_MUTANT_SHARDS` in `xtask/src/cli.rs` from `24` to `48` (within
  `MAX_MUTANT_SHARDS = 64`) so cold unmutated full-workspace baselines and full-workspace mutation
  shards across the expanding workspace complete reliably within the 60-minute `mutation-shards`
  job budget on standard 4-vCPU runners while infinite-loop mutants still fail closed. No mutation
  targets, digest bindings, or zero-missed / zero-timeout gates are relaxed.
- **2026-12-16 (CI Full-Sweep Sharding, Kani Runner Headroom & Digest-Pinned Registry Mirror):**
  Raised `DEFAULT_FULL_MUTANT_SHARDS` from `48` to `64` and `MAX_MUTANT_SHARDS` from `64` to `128`
  in `xtask/src/cli.rs`, increased `mutation-shards` `timeout-minutes` from `60` to `120` in
  `.github/workflows/ci.yml` (bound by `MAX_PRIMARY_MUTATION_SHARD_TIMEOUT_MINUTES = 120` in
  `xtask/src/policy/matrix.rs`), increased `[gates.kani_proofs].harness_timeout_seconds` from
  `120` to `180` in `ci/gates.toml` and `kani-proofs` `timeout-minutes` from `45` to `60`, and
  switched `postgres-rls-conformance-matrix` to `mirror.gcr.io/library/postgres:{15,16,17}-alpine`
  preserving the exact pinned OCI manifest SHA-256 digests with a bounded 3-attempt fail-closed
  `docker pull` retry loop so shared CI runner IPs do not fail on anonymous Docker Hub rate limits.
  No mutation targets, formal verification assertions, coverage floors, or image digest pinning
  checks are relaxed.
- **2026-12-22 (Bounded Kani Workflow Time Budget):** Introduced
  `MAX_KANI_PROOFS_TIMEOUT_MINUTES = 120` in `xtask/src/policy/matrix.rs` and raised the
  `kani-proofs` job `timeout-minutes` in `.github/workflows/ci.yml` from `60` to `120` so the
  expanding sequential workspace harness suite (measured at `67m51s` on `ubuntu-24.04`) completes
  reliably with headroom. No per-harness timeout, memory ceiling, solver, or proof assertion is
  relaxed.
- **2026-12-23 (Trust-Anchor Kani Harnesses & All-Features Unix Cross-Target Checks):** Added
  thirteen `munio-trust-anchor` codec Kani harnesses under the existing 120-minute bounded
  `kani-proofs` workflow budget and extended the dedicated Unix cross-target checks in
  `.github/workflows/ci.yml` and `xtask/src/policy/matrix.rs` to verify both default and
  `--all-features` builds for `munio-store-local`, `munio-trust-anchor`, and
  `munio-approver-app` on `aarch64-unknown-linux-gnu` and `x86_64-unknown-freebsd`. No per-harness
  timeout, memory ceiling, solver, or proof assertion is relaxed.
- **2026-12-24 (PostgreSQL 15–19 RLS Conformance Matrix & Policy Binding):** Extended
  `postgres-rls-conformance-matrix` in `.github/workflows/ci.yml` from PostgreSQL `{15, 16, 17}`
  to all five supported major versions `{15, 16, 17, 18, 19}` with refreshed immutable OCI
  multi-arch manifest digests on `mirror.gcr.io/library/postgres:<major>-alpine` covering the
  patched security floor (`15.20`, `16.16`, `17.12`, `18.7`, and `19.0`), and bound both
  `postgres-rls-conformance-matrix` and the `PostgreSQL RLS Conformance` aggregate job
  (`postgres-rls-conformance`) fail-closed in `xtask/src/policy/matrix.rs` so no required
  PostgreSQL major version, digest pin, or live RLS execution invariant can drift silently.
- **2026-12-24 (PostgreSQL RLS Session-Default Posture Enforcement):** Extended
  `TenantRlsDdl::rls_posture_check_sql`, `ResolverRlsDdl::role_disjointness_check_sql`, and
  `ResolverRlsDdl::rls_posture_check_sql` in `crates/munio-contracts/src/tenancy.rs` to inspect
  `pg_catalog.pg_db_role_setting` (rejecting any `munio.*` role-specific, database-wide,
  cluster-wide, or `MEMBER`-reachable parent/login-member default, including empty-string defaults),
  `pg_catalog.current_setting('<guc>', true)` across all fifteen canonical `munio.*` GUCs in
  `ContextGucStatement::ALL` and `ResolverContextGucStatement::ALL` (rejecting `ALTER SYSTEM`,
  `postgresql.conf`, startup options, and leaked session-scoped `SET munio.*` values when visible
  in the executing session despite PostgreSQL's `GUC_NO_SHOW_ALL` hiding of unregistered custom
  placeholder variables from `pg_catalog.pg_settings`; protection across other pooled connections
  also depends on the prescribed `DISCARD ALL`/`RESET ALL` pool reset and transaction-local binding
  of every canonical GUC, with an optional per-checkout canonical-GUC check), and
  `pg_catalog.pg_settings` (covering any extension-registered `munio.*` parameters), while keeping
  the four `*_PG_NORMALIZED` `pg_get_expr` predicate constants unchanged. Extended
  `crates/munio-tenancy/tests/pg_rls_conformance.rs` to verify live `server_version_num` against
  the expected matrix major version and to exercise default-free fresh sessions, transaction-local
  `COMMIT`/`ROLLBACK`, independent `RESET ALL` and `DISCARD ALL` reset behavior on separately
  dirtied sessions, unrelated non-`munio.*` positive controls, and fail-closed rejection of
  `ALTER ROLE`, `ALTER DATABASE`, `ALTER ROLE ALL`, `MEMBER`-reachable role, leaked session `SET`,
  and `ALTER SYSTEM` defaults across PostgreSQL 15–19 without widening runtime grants.
- **2026-12-25 (Trust-Anchor Codec Production-Entry Kani Harnesses & Auxiliary/Production Boundary):**
  Added thirteen bounded `Kani` harnesses in `munio_trust_anchor::codec::kani_proofs` registered
  in `ci/gates.toml`, distinguishing the existing reduced-dimension auxiliary raw-codec proofs
  (`kani_*_subject_encode_decode_roundtrip`, `kani_*_subject_decode_then_encode_canonical`,
  `kani_split_strict_lf_lines_enforces_framing_and_bounds`, which exhaustively prove
  roundtrip/canonicality over scaled-down field widths using fixed stack buffers) from the
  production-entry and production-stage harnesses exercising full-width heap/production codecs
  directly with zero `#[cfg(kani)]` cryptographic bypasses, classified explicitly by symbolic
  input scope:
  - **Symbolic input bytes (1 harness):**
    - `kani_split_strict_lf_lines_byte_sweep_production_entry` (`#[kani::unwind(4)]`): calls
      production `split_strict_lf_lines` on `[b0, b'\n']` for all symbolic `b0` in `0x00..=0xFF`
      and `max_lines <= 1`, proving CR/LF framing rejection, UTF-8 rejection for `0x80..=0xFF`,
      capacity rejection, and 1-line acceptance for all 126 other ASCII payload bytes.
  - **Symbolic parameter or case selection over concrete payloads / alphabet (4 harnesses):**
    - `kani_split_strict_lf_lines_production_entry` (`#[kani::unwind(6)]`): calls production
      `split_strict_lf_lines` on concrete empty input (`max_lines` in `{0, 1}`), concrete 3-byte
      framing rejections (CR injection, trailing empty line, unterminated multi-line tail), and
      all 16 symbolic 2-byte buffers selected over the concrete 4-byte alphabet `[\r, \n, a, |]`
      with `max_lines <= 1`.
    - `kani_split_strict_lf_lines_two_line_production_entry` (`#[kani::unwind(6)]`): calls
      production `split_strict_lf_lines` on concrete 2-line input `b"a\nb\n"` across symbolic
      `max_lines <= 2`, proving exact multi-line reconstruction and capacity enforcement.
    - `kani_decode_components_for_suite_production_entry` (`#[kani::unwind(8)]`): calls production
      `decode_components_for_suite` across symbolic `(suite_idx, case)` selection covering all
      four `SignatureSuite` variants (`expected_count` in `1..=3`), 1–4 component counts, and
      malformed component/hex/delimiter/whitespace classes over concrete payload slices.
    - `kani_rollover_subject_encode_decode_production_entry` (`#[kani::unwind(136)]`): calls
      production `encode_rollover_subject` and `decode_rollover_subject` on a concrete full-width
      267-byte canonical rollover subject roundtrip, concrete zero-alloc encode rejections
      (`first_retained_sequence` in `{0, 1, u64::MAX}` and `GENESIS_PREV_DIGEST`), and symbolic
      case selection over concrete early-fail decode tamper payloads (reduced-width symbolic
      canonical decode->encode is proved by `kani_rollover_subject_decode_then_encode_canonical`).
  - **Fixed-input bounded safety and rejection fixtures (8 harnesses):**
    - `kani_decode_log_entry_line_pre_digest_production_entry` (`#[kani::unwind(76)]`) and
      `kani_decode_rollover_line_pre_digest_production_entry` (`#[kani::unwind(86)]`): call the
      production `decode_log_entry_line` and `decode_rollover_line` entry points directly on
      fixed concrete inputs covering every pre-digest rejection class (CR/LF bounds, empty line,
      foreign header, empty fields, foreign/unknown signature domain, invalid signature suite,
      and malformed leading digest hex).
    - `kani_parse_log_entry_line_frame_valid_production_helper` (`#[kani::unwind(1210)]`),
      `kani_finish_log_entry_line_decode_valid_production_helper` (`#[kani::unwind(420)]`),
      `kani_decode_log_entry_line_frame_rejections_helpers` (`#[kani::unwind(410)]`),
      `kani_parse_rollover_line_frame_valid_production_helper` (`#[kani::unwind(830)]`),
      `kani_finish_rollover_line_decode_valid_production_helper` (`#[kani::unwind(290)]`), and
      `kani_decode_rollover_line_frame_rejections_helpers` (`#[kani::unwind(300)]`): exercise the
      exact production frame-parsing (`parse_*_line_frame`) and payload-assembly
      (`decode_checkpoint_subject` / `finish_*_line_decode`) stages of `decode_log_entry_line` and
      `decode_rollover_line` on fixed valid CNSA2 lines (with exact frame-to-payload canonical
      subject handoff verified against live encoders in unit tests) and fixed malformed
      digest/subject-hex/subject rejection classes.
  Full SHA-256/SHA-512 recomputation inside `decode_log_entry_line` and `decode_rollover_line`
  exceeds the 180-second per-harness CBMC cap and is verified end-to-end across all four
  `SignatureSuite` variants and digest/subject tamper vectors by unit tests without introducing
  any `#[cfg(kani)]` cryptographic bypass.
  No per-harness timeout, memory ceiling, solver, or proof assertion is relaxed.
- **2026-12-10 (Structured Kani Unreachable-Check Classification):** Replaced description-prefix
  exemptions in `xtask/src/evidence.rs` (`verify_kani_log_output`) with structured CBMC/Kani
  property-class classification (`<owner>.<class>.<index>`). Harness-owned assertions
  (`<harness>.assertion.<N>`, including harness closures `<harness>::{closure#...}`) fail closed
  whenever reported `UNREACHABLE` regardless of description text, because Kani `--output-format
  regular` and `--export-json` assign identical property class and description text to user
  assertions and compiler MIR assertions. Only structured CBMC/Kani compiler-instrumentation
  property classes (`arithmetic_overflow`, `array_bounds`, `bit_count`, `bounds_check`,
  `division-by-zero`, `exact_div`, `finite_check`, `overflow`, `pointer`, `pointer_arithmetic`,
  `pointer_dereference`, `pointer_primitives`, `undefined_shift`, `unwind`) and non-harness callee
  checks are admitted when `UNREACHABLE` alongside satisfied `kani::cover!` properties;
  user-callable `safety_check` and all unclassified harness check classes fail closed on
  `UNREACHABLE`.
- **2026-12-10 (Native Multi-Platform CI Runtime Matrix):** Activated native CI test and doctest
  execution in `ci/matrix.toml` and `.github/workflows/ci.yml` for `aarch64-unknown-linux-gnu`
  (`ubuntu-24.04-arm`), `x86_64-pc-windows-msvc` (`windows-2022`), and `aarch64-apple-darwin`
  (`macos-15`) alongside the primary `x86_64-unknown-linux-gnu` (`ubuntu-24.04`) governance job,
  aggregated under the required `Governance & Rust Checks` check (`rust-governance` with
  `if: always()`). Added `xtask/src/policy/matrix.rs` to cross-bind `ci/matrix.toml`,
  `ci/tools.lock.toml`, `rust-toolchain.toml`, `ci/gates.toml`, and `.github/workflows/ci.yml`
  fail-closed against runner, target, compiler-release, tool-pin, matrix metadata, or
  aggregate-dependency drift; enforced `MUNIO_REQUIRE_WINDOWS_SYMLINK_PROBE=1` plus NTFS
  directory-junction rejection tests on native Windows CI; and tracked the pure-std Windows
  file-identity and directory-flush boundary under
  `windows-pure-std-local-store-durability-and-identity` in `governance/exceptions.toml`.
- **2026-12-10 (Subprocess Containment Scope & Hygiene Git Runner):** Clarified the quality-gate
  runner's containment boundary in this decision record: on Linux, `harness_memory_limit_bytes`
  (`ulimit -v`) is a per-process address-space limit rather than a cgroup-wide memory cap, and
  descendants calling `setsid()`/`setpgid()` escape group-directed teardown (`setpgid(0, 0)` /
  negative-PGID signaling). Hardened the bounded Git runner in `xtask/src/hygiene/git.rs` without
  `unsafe` code to isolate Unix Git invocations in dedicated process groups (`CommandExt::process_group(0)`),
  start detached bounded pipe I/O threads fallibly via `std::thread::Builder::spawn`, back off
  process-state polling exponentially (`15ms` to `250ms`) while waiting on slow commands, probe
  live process-group membership before reaping so normal single-process completions skip redundant
  post-exit group kills while surviving descendants are still terminated before leader reaping,
  batch historical blob reads through `git cat-file --batch` (up to 512 unique OIDs per command),
  keep the RAII child-teardown guard armed until `Child::wait()` succeeds so failed waits still
  tear down and preserve teardown diagnostics alongside pipe-overflow, timeout, I/O-thread-start,
  probe, and cleanup failures, explicitly disable lazy object fetching and remote transports
  (`GIT_NO_LAZY_FETCH=1`, `GIT_ALLOW_PROTOCOL=""`), bind repository discovery with validated
  `GIT_CEILING_DIRECTORIES`, and fail closed with explicit `missing-git-object`,
  `git-repository-not-found`, and `unrepresentable-git-ceiling` errors across range validation and
  commit-identity collection. On Windows/non-Unix targets, the pure-std runner uses no Job Object
  and teardown kills and waits for only the direct child (surviving descendants are not explicitly
  terminated and can keep detached pipe readers blocked until their pipes close or they exit;
  stronger Windows containment would require a reviewed safe Job Object wrapper).

- **2026-12-25 (Reverse-Dependency-Scoped Pull-Request Mutation Planning):** Upgraded
  `xtask/src/mutants.rs` (`plan_mutations` / `parse_and_verify_worker_plan`) and
  `xtask/src/quality.rs` (`read_workspace_cargo_metadata_no_deps`) so pull requests modifying only
  Rust source or integration test files (`src/**/*.rs`, `tests/**/*.rs`) inside non-`xtask`
  workspace packages (plus optional allowlisted inert files) load offline workspace-only
  (`cargo metadata --format-version 1 --no-deps --offline --locked`) metadata, validate a strict
  one-to-one match against root `Cargo.toml` `[workspace].members`, compute the full transitive
  reverse-dependency closure (covering normal, dev, build, and target-specific workspace path
  dependencies), and run `Scoped` mode across all declared mutation targets in that closure using
  `DEFAULT_PR_MUTANT_SHARDS` (`8`) shards. Any manifest/build-script/fixture/CI/governance edit,
  metadata load or validation error, `xtask` inclusion in the closure, empty declared target set
  for changed packages, or closure exceeding 50% of declared workspace targets fails closed to a
  full-workspace 64-shard sweep (`Full`). Shard workers independently verify the same offline
  reverse-dependency closure, `xtask` exclusion, and 50% threshold before executing any `Scoped`
  plan; pushes to `main` and nightly schedules unconditionally execute the full-workspace sweep.
- **2026-12-26 (Sharded Bounded Kani CI Verification & Fail-Closed Harness Discovery):** Split CI
  bounded Kani verification in `.github/workflows/ci.yml` into an 8-shard parallel
  `kani-proofs-matrix` (`timeout-minutes: 120`, matrix values `"0/8"` through `"7/8"` passed to
  `cargo xtask verify-kani --shard "${KANI_SHARD}"`) gated by a fail-closed `kani-proofs`
  (`Bounded Kani Formal Verification`) aggregate check. The `[gates.kani_proofs].command` entry
  (`["cargo", "xtask", "verify-kani"]`) in `ci/gates.toml` designates the complete unsharded suite
  of all declared harnesses, while `.github/workflows/ci.yml` defines its 8-way CI partition bound
  through `xtask/src/policy/matrix.rs` (verifying `setup_teardown_headroom_seconds = 1200`,
  per-shard worst-case time budgets
  `shard_harnesses * harness_timeout_seconds + setup_teardown_headroom_seconds <=
  timeout_minutes * 60`, and exact `0..N` shard coverage). Hardened `xtask` Kani harness discovery
  to strip comments and string/char literals before attribute parsing, track inline `mod` nesting
  and delimiter depth, detect whitespace/comment-qualified and `cfg_attr`-wrapped `#[kani::proof]`
  items, enforce `crates/*/src/` as the sole governed harness root (failing closed on Kani proofs
  or attributes in non-`src` crate directories such as `tests/`, `benches/`, `examples/`, or
  crate-root `.rs` files), and fail closed on macro-metavariable attributes (`#[$...]`),
  macro-forwarded `kani::proof` / `kani::proof_for_contract` tokens, non-UTF-8 paths,
  non-file/non-directory entries, non-`NotFound` metadata errors, `src/bin/` layouts, and
  `#[path]` / `#![path]` / `#[cfg_attr(..., path = ...)]` directives. No per-harness timeout,
  memory ceiling, solver, or proof assertion is relaxed.
- **2026-12-26 (Custody-Seal External Macro Provider Trust Boundary):** Governed external
  registry/git macro dependencies explicitly under `[gates.custody_seal_gate]` in `ci/gates.toml`
  via `allowed_external_macro_providers` and enforced the boundary across both default-feature and
  `--all-features` full-resolution `cargo metadata` graphs in `xtask/src/policy/custody_seal.rs`
  and `xtask/src/policy/mod.rs`. Every external package transitively reachable from workspace
  members must either be explicitly reviewed and listed in `allowed_external_macro_providers`
  (explicitly recorded as a trusted provider whose macro expansion is outside lexical scanner
  visibility) or verified fail-closed to be an ordinary non-macro dependency (no `proc-macro`
  target, supported Edition 2018/2021/2024, library targets confined inside the package directory,
  and scanned library `.rs` sources free of `macro_export`, Macros 2.0 `macro` items, `include`,
  `${...}` metavariable expressions, `$name!` invocations, and escaping/non-literal
  `#[path = ...]`). Any unreviewed direct or transitive external macro provider fails policy with
  `unreviewed-custody-seal-external-macro-provider`. Existing workspace source-inclusion,
  `build.rs`, `proc-macro`, glob-import, `#[path = ...]`, and declarative macro fragment-specifier
  (`literal`, `lifetime`, `expr`, `expr_2021`) controls remain unchanged and are documented in
  `CONTRIBUTING.md` and `custody_seal.rs` rustdoc.

## Alternatives Considered

- Unit tests alone without mutation or formal bounds: rejected for security-critical parsers
  and trust-floor monotonicity.
- Whole-product formalization: rejected as impractical across OS FFI and database adapters.

## Migration & Rollback

Tool outages, empty test sets, or timed-out required proofs fail closed as `blocked` and are
never coerced into a pass.

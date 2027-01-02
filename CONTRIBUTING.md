# Contributing to Munio

Thank you for your interest in Munio. All contributions are licensed under `Apache-2.0`.

## Requirements

1. **Developer Certificate of Origin (DCO) & Signed Commits:** Every commit in a pull request
   range (including merge commits, if any; linear rebase onto `main` is preferred) must carry a
   `Signed-off-by:` trailer matching the author or committer email attesting contributor rights
   and be cryptographically signed. Dedicated contributor automation may sign commits under a
   separate contributor signing identity distinct from the human `lead` principal and the
   `munio/gatekeeper` publisher, carrying that contributor signing identity's `Signed-off-by:`
   trailer and cryptographic signature; the human `lead` principal remains accountable for
   configuring, authorizing, and reviewing automation-authored contributions, and merging still
   requires independent review and explicit human `lead` authorization.
2. **Automated Tooling & Provenance:** Disclose any automated authoring assistance in the pull
   request template and verify every change against the full local test and hygiene suite.
3. **Rust `1.100.1` (`edition = "2024"`) Guardrails:**
   - Workspace default is `unsafe_code = "forbid"` (ADR-0004-A1).
   - No `.unwrap()`, `.expect()`, `panic!`, `todo!`, `unimplemented!`, or `dbg!` in handwritten
     code, including tests (`clippy.toml`).
   - Use `#[expect(..., reason = "...")]` instead of `#[allow(...)]`.
4. **Local Verification Before Opening a PR:**
   - Pre-warm locked workspace dependencies before offline or sandboxed checks:
     `cargo fetch --locked`.
   - When running tests inside sandboxed environments or under a non-standard temporary directory,
     set `MUNIO_TEST_TMPDIR` to an existing non-symlink directory whose parent chain is owned by
     the current user (or root) and free of world-writable unsticky directories.
   - `cargo fmt --all -- --check`
   - `cargo clippy --workspace --all-targets --locked -- -D warnings`
   - `cargo nextest run --workspace --locked --profile ci`
   - `cargo test --workspace --doc --locked`
   - `cargo xtask policy-check`:
     - Validates repository-tracked Cargo and toolchain configuration against
       `ci/cargo-baseline.toml`, pinned pre-Cargo verifier assets
       (`ci/scripts/verify-cargo-config.py` and `.github/actions/verify-cargo-config/action.yml`),
       feature graphs, unsafe-boundary rules, CI workflow bindings, ruleset declarations
       (including code-owner review), and custody-seal source-usage invariants:
       - **Inspected workspace boundary:** Every non-allowlisted workspace member (outside
         `munio-contracts` and `[gates.custody_seal_gate].allowed_crates`) must use Edition 2021
         or 2024 and is lexically scanned across all `.rs` files in the package directory. The
         scanner rejects unquoted references to `ASSERTED_SEAL` / `seal_with_assertion`,
         standalone `include` identifiers, `custom-build` / `proc-macro` targets, glob imports
         other than private `use super::*;`, out-of-package or dynamic `#[path = ...]`
         redirections, attribute-position `$` metavariables, `${...}` metavariable expressions,
         dynamic `$name!` macro invocations, and declarative macro fragment specifiers outside
         non-raw `literal`, `lifetime`, `expr`, and `expr_2021` (other fragment kinds such as
         `ident`, `path`, `tt`, `meta`, `item`, `ty`, `pat`, `pat_param`, `stmt`, `block`, and
         `vis` fail closed).
       - **External macro provider trust boundary:** Every external registry/git dependency
         transitively reachable from workspace members under default features or `--all-features`
         is either explicitly reviewed and listed in
         `[gates.custody_seal_gate].allowed_external_macro_providers` (trusted uninspected macro
         providers whose macro expansions are outside the lexical scanner boundary) or
         verified to be an ordinary non-macro dependency (no `proc-macro` target, Edition
         2018/2021/2024, library targets inside the package directory, and scanned library `.rs`
         sources free of `macro_export`, Macros 2.0 `macro` keywords, `include`, `${...}`,
         `$name!`, and escaping or non-literal `#[path = ...]`). Unreviewed external procedural
         or declarative macro providers fail closed with
         `unreviewed-custody-seal-external-macro-provider`.
       - **Intentionally outside the lexical scanner boundary:** Comments and string/char
         literals (including rustdoc fenced doctests and `include_str!` documentation files),
         rustdoc flag channels (`RUSTDOCFLAGS` / `rustdocflags`), and the macro expansion output
         of reviewed providers explicitly listed in
         `[gates.custody_seal_gate].allowed_external_macro_providers`.
     - Permits reviewed local developer tooling in `$CARGO_HOME/config.toml` (mirror registries,
       `sccache`, linkers, target runners, `[net]`, and `[term]`) while failing closed on
       graph-mutating ambient overrides (`CARGO_PATHS`, `CARGO_PATCH_*`, `CARGO_UNSTABLE_*`,
       `CARGO_PROFILE_*_RUSTFLAGS`, local/git `CARGO_SOURCE_*`, non-HTTPS registry/source index
       overrides) and uninspected `RUSTFLAGS`/`CARGO_*_RUSTFLAGS`/`RUSTDOCFLAGS` values.
     - Because Cargo reads `.cargo/config*` before executing a Cargo alias, CI (including
       `.github/workflows/scheduled.yml`) runs `.github/actions/verify-cargo-config` before any
       Cargo invocation (loading `ci/scripts/verify-cargo-config.py` and `ci/cargo-baseline.toml`
       from `pull_request.base.sha` on pull requests once present in base history), builds `xtask`
       into an isolated `--target-dir`, and invokes `xtask policy-check --root` from `/tmp`.
     - Candidate-checkout CI remains a fast-feedback check that cannot independently enforce
       policy against pull-request edits to workflow or `xtask` files; authoritative enforcement on
       untrusted pull requests rests with code-owner branch controls and the out-of-band
       `munio/gatekeeper` controller (see item 7 for current `governance/gatekeeper.toml`
       activation status).
   - `cargo xtask hygiene`
   - `cargo xtask ruleset-drift --target <branch|tag> --expected <path> --observed <path>`
     (operator-run live verification comparing repository-tracked `.github/rulesets/branches.json`
     or `.github/rulesets/tags.json` against a live GitHub ruleset API snapshot; `--target` is
     mandatory)
   - `cargo deny --all-features check`
   - `cargo vet`
5. **External Imports & Compliance Content:** Never copy third-party benchmark prose or
   non-Apache code without a recorded entry in `governance/legal-register.toml` (`LEGAL-PACK-001`).
6. **UTF-8 Text-Only Repository Policy:** The repository hygiene scanner (`cargo xtask hygiene`)
   fails closed on all binary files, non-UTF-8 files, and control characters (other than TAB, LF,
   and CR) so every tracked file remains directly auditable.
7. **Base-Revision PR Neutrality vs. Authoritative Out-of-Band Enforcement:**
   - The compiled-in digest (`PINNED_HYGIENE_RULES_SHA256`) is a local self-consistency drift
     check only.
   - GitHub Actions `Pull Request Neutrality` and `Pull Request Metadata Neutrality` check out
     the immutable pull request base revision (`github.event.pull_request.base.sha`) first with
     zero repository secrets (`persist-credentials: false`), execute base
     `./.github/actions/verify-cargo-config`, build `xtask`, and load `ci/hygiene-rules.toml` by
     absolute path before any candidate tree is fetched, inspecting the pull request tree
     (`--root`), commit range, and metadata strictly as data from `/tmp`. Coordinated PR edits to
     `.github/actions/verify-cargo-config`, `xtask`, and `ci/hygiene-rules.toml` cannot weaken
     neutrality enforcement for that same PR when workflow files are unchanged.
   - Because GitHub Actions loads `on: pull_request` workflow YAML from the candidate revision,
     candidate-loaded workflows still cannot independently defeat pull request edits to
     `.github/workflows/**`. Authoritative tamper-resistant enforcement (evaluating candidate PRs
     from a trusted workflow/controller definition against immutable `main` policy, applying any
     out-of-band extra vocabulary via `--extra-rules-file`, verifying DCO and cryptographic
     signatures, and enforcing independent maintainer approval) remains assigned exclusively to
     the out-of-band `munio/gatekeeper` controller (`integration_id: 5978459`, `ADR-0002`).
   - **Scanner & Rule-Format Compatibility:** Changes to `ci/hygiene-rules.toml` (including schema
     bumps) can land in a single PR because base-revision neutrality parses only the base rules
     file while `Governance & Rust Checks` validates the candidate scanner against candidate rules.
     Breaking schema changes to files parsed by `xtask hygiene --root` (`.cargo/config.toml`,
     `ci/gates.toml`, `governance/ownership.toml`, `.github/CODEOWNERS`) must land parser support
     on `main` first, then migrate the file in a follow-up PR (`ADR-0002`).
   - In the current repository configuration (`governance/gatekeeper.toml`), `activation_enabled`
     remains `false` and authenticated evidence verification fails closed (`xtask evidence-check`)
     until cryptographic signature verification is provisioned and gatekeeper activation criteria
     (signed attestation verification, live ruleset drift check, and external controller deployment)
     are satisfied.
8. **Governance Exception Expiry & Renewal:**
   - Every accepted risk exception in `governance/exceptions.toml` must declare an explicit
     `review_by` UTC date (`YYYY-MM-DD`), registered owner role, affected scope paths, risk
     statement, and non-empty compensating controls.
   - `cargo xtask policy-check` intentionally fails closed on both pull request and `main` push
     CI runs once any non-closed exception passes its `review_by` date so accepted risks cannot
     silently become indefinite.
   - Before `review_by`, the `lead` principal must either resolve the underlying risk and update
     the exception to `status = "closed"`, or open a dedicated risk-review pull request renewing
     `review_by` (for example, on a quarterly 90-day cadence) with updated compensating controls.

## Labels and Triage

The canonical repository label catalog lives in `.github/labels.json` and is validated by
`cargo xtask policy-check` (`labels-contract`). Labels are organized into six groups:

- **`kind/*`** (`kind/bug`, `kind/feature`, `kind/rfc`, `kind/hardening`, `kind/compliance`,
  `kind/docs`, `kind/refactor`, `kind/test`, `kind/dependency`, `kind/flake`): primary
  classification of an issue or pull request. Use `kind/rfc` instead of `kind/feature` when an
  item requires a recorded design decision before implementation.
- **`area/*`**: primary subsystem or governance surface touched by the work.
- **`priority/*`** (`priority/p0`–`priority/p3`): urgency tier. `priority/p0` (critical security,
  data-integrity, or broken `main`) is assigned exclusively by the human `lead` principal or
  designated maintainers.
- **`release/*`**: release-train modifiers (`release/blocker`, `release/compat-review`,
  `release/no-changelog`).
- **`status/*`**: triage lifecycle (`status/triage` -> `status/needs-info` / `status/accepted` /
  `status/blocked` / `status/declined`). `status/manual-triage` marks items excluded from future
  automated labeling workflows and is currently enforced manually by maintainers.
- **`community`**: top-level newcomer labels (`good first issue`, `help wanted`).

New issues enter triage under `status/triage` until maintainers confirm `kind/*`, `area/*`, and
`priority/*` and transition them to `status/accepted`, `status/needs-info`, `status/blocked`, or
`status/declined`.

## Review & Publication Flow

Pull requests undergo independent, automated, credential-free maintainer verification
(`maintainer-review`) and separate authorization by the single human principal (`lead`) before
signed publication by the Gatekeeper service (`ADR-0002`).

## Release Preparation and Tagging Order

When publishing a crate release (`vX.Y.Z`), run the following sequence so tracked documentation
matches the signed release tag without creating a chicken-and-egg drift failure:

1. Ensure the provenance-capable release workflow (`.github/workflows/release.yml`) is merged on
   `main`.
2. Open a release-preparation pull request updating `CHANGELOG.md` and `governance/crates.toml`,
   and regenerate the tracked status blocks with `cargo xtask docs-status --write`. Pre-tag CI runs
   `cargo xtask docs-status --check`, which renders deterministically from tracked repository files
   without requiring the not-yet-created Git tag.
3. Merge the release-preparation pull request into `main`.
4. Mint the signed annotated release tag `vX.Y.Z` on the merged `main` commit (or an ancestor of
   `HEAD`) and run `cargo xtask docs-status --check --require-release-evidence` as the post-tag
   release verification gate to confirm that the annotated tag exists in `HEAD` history and that
   `.github/workflows/release.yml` carries provenance attestation.

## Crate Registry Transitions & Community Markdown Subset

- **Structured `CHANGELOG.md` transition records (`governance/crates.toml`):** Whenever a pull
  request changes a crate's `maturity` or `since` value, introduces a crate directly at `preview`
  or `stable` maturity or with a released `since` version, or removes a crate from
  `governance/crates.toml`, record each transition explicitly as a bullet (or semicolon-separated
  segment within a bullet) under `## [Unreleased]` in `CHANGELOG.md` using one of these canonical
  forms (each accepting an optional trailing `(...)` rationale):
  - `` - `<package>` maturity: `<from>` -> `<to>` ``
  - `` - `<package>` since: `<from>` -> `<to>` ``
  - `` - `<package>` added maturity: `<to>` ``
  - `` - `<package>` added since: `<to>` ``
  - `` - `<package>` removed ``
- **Supported community-doc Markdown subset (`README.md`, `SECURITY.md`, `CONTRIBUTING.md`,
  `GOVERNANCE.md`, `SUPPORT.md`):** The offline link and heading validator accepts ATX headings
  (`#`..`######`), inline links and images (`[text](dest)` / `![alt](dest)` including `<...>`
  destinations and optional titles), HTTP(S) autolinks (`<https://...>`), fenced/indented code
  blocks, equal-length backtick code spans, HTML comments (`<!-- ... -->`, ignored), and standard
  UTF-8 prose with backslash punctuation escapes. Setext headings, reference-style links/definitions,
  raw HTML tags, HTML character references (`&amp;`, `&#...;`), and unclosed HTML comments fail
  closed (`doc-markdown-unsupported: <construct>`).

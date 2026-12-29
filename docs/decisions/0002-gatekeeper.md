# ADR-0002: Accountable Maintainers, Signed Publication, and Observed Protections

- **Status:** Ratified (amended by `ADR-0002-A1`)
- **Owner:** `lead`
- **Decision ID:** `ADR-0002`

## Decision

Munio separates five distinct responsibilities:

1. **Single Human Principal (`lead`, `security`, `supply-chain`, `safety`, `legal`):** Romain
   Wager (`@romainwager`), bound in `governance/identities.toml`.
2. **Independent Maintainers (`maintainer-review`):** Independent, automated, credential-free
   maintainer verification operating on immutable frozen revisions. Normal merges require at least
   `minimum_independent_reviews = 2` independent reviews (`governance/gatekeeper.toml`),
   consolidated into a single signed attestation under `gatekeeper_authority = "munio-gatekeeper"`,
   paired with separate authorization by the single human principal (`lead`).
3. **Delegated Publisher & Signer (`gatekeeper-service`):** `anattix-munio-gatekeeper` (App ID
   `5978459`), the sole expected source of the required `munio/gatekeeper` check.
4. **Observation & Audit (`observation-service`, `admin-collector`):** Separate read-only /
   GET-allowlisted identities verifying repository-level rulesets (`source_type = "Repository"`).
5. **Metadata Publisher (`metadata-publisher`):** `anattix-munio-metadata-publisher`, a distinct
   GitHub App separated by both App slug and App ID from `anattix-munio-gatekeeper` and all other
   declared Apps, strictly bounded to `metadata:read`, `issues:write`, `pull_requests:read`, and
   `contents:read`, with no `checks:*` or `statuses:*` authority and no required check context.

Actively exploited or embargoed security fixes may use `EMERGENCY-SEC`: at least `1` of `2`
independent reviews (`emergency_pre_merge_reviews = 1`) plus signed `security` authorization
before merge, with the remaining independent review completed within `72` hours
(`emergency_sec_deadline_hours = 72`). Pre-merge evidence validation (`xtask evidence-check`)
bounds the partial-evidence expiration and `followup_deadline_unix` window relative to issuance;
post-merge 72-hour follow-up completion tracking and persistent anchoring of the first emergency
attestation timestamp are owned by the external `anattix-munio-gatekeeper` service.

## Amendment Record (`ADR-0002-A1`)

- **Approved by:** `lead` (`@romainwager`)
- **Summary:** Consolidates the public gatekeeper evidence identity under the single global
  authority `gatekeeper_authority = "munio-gatekeeper"` in `governance/gatekeeper.toml`, replacing
  reviewer-specific identifiers and numeric score fields while retaining the machine-readable
  quorum (`minimum_independent_reviews = 2`), `EMERGENCY-SEC` policy bounds
  (`emergency_pre_merge_reviews = 1`, `emergency_sec_deadline_hours = 72`), and commit-bound
  distinct opaque reviewer attestations (`reviews`) in the evidence schema.
- **Rationale:** Keeps private review-environment details separate from the public repository
  while preserving verifiable multi-reviewer quorum and strict separation of duties.

## Pull Request Neutrality Trust Boundary & Scanner Compatibility Policy

1. **Base-Revision Action, Scanner & Rules Execution:** Both `Pull Request Neutrality`
   (`.github/workflows/ci.yml`) and `Pull Request Metadata Neutrality`
   (`.github/workflows/pr-metadata.yml`) check out the immutable pull request base commit
   (`github.event.pull_request.base.sha`) first with `persist-credentials: false`, execute the
   base revision's `./.github/actions/verify-cargo-config` before invoking Cargo, build `xtask`
   from that base commit into an isolated `--target-dir`, load the base revision's
   `ci/hygiene-rules.toml` by absolute path, and execute the resulting binary from the neutral
   working directory `/tmp`:
   - `Pull Request Neutrality` checks out `pull_request.base.sha` first, runs base
     `./.github/actions/verify-cargo-config`, verifies `HEAD == PR_BASE_SHA`, copies base
     `ci/hygiene-rules.toml` and builds base `xtask` into an isolated temporary directory under
     `RUNNER_TEMP` before fetching the candidate pull request revision into `${GITHUB_WORKSPACE}`
     strictly as data, and then inspects the candidate workspace and `base..head` commit range via
     `--root` without executing any candidate-controlled action or binary.
   - `Pull Request Metadata Neutrality` checks out only `pull_request.base.sha` with
     `persist-credentials: false`, runs base `./.github/actions/verify-cargo-config`, verifies
     `HEAD == PR_BASE_SHA`, builds base `xtask`, and pipes the pull request title and body
     strictly as stdin data.
   - Coordinated pull request edits to `.github/actions/verify-cargo-config`, `xtask/src/hygiene/`,
     and `ci/hygiene-rules.toml` cannot alter the neutrality evaluation of that same pull request
     when workflow YAML files are unchanged.
2. **Authoritative Workflow Definition Boundary:** GitHub Actions loads `on: pull_request`
   workflow definitions from the candidate pull request revision rather than from the base branch.
   Consequently, base-revision execution inside `.github/workflows/ci.yml` and
   `.github/workflows/pr-metadata.yml` closes candidate scanner/rules tampering when workflows are
   unchanged, but a workflow loaded from the candidate revision is **not** independently
   authoritative against pull request edits to `.github/workflows/**`. Authoritative enforcement
   requires workflow definitions and attestation signing owned by a trusted base or the out-of-band
   `munio/gatekeeper` controller (`integration_id: 5978459`), reinforced by code-owner review on
   workflow and governance files (`.github/rulesets/branches.json`).
3. **Compatibility Policy for Scanner & Rule-Format Changes:**
   - **Rule-content or rule-schema changes (`ci/hygiene-rules.toml`):** Because base-revision PR
     neutrality reads only the base revision's `ci/hygiene-rules.toml` as rules and inspects the
     candidate `ci/hygiene-rules.toml` strictly as UTF-8 text data, tightening rules or evolving
     the `ci/hygiene-rules.toml` schema works in a single pull request as long as the modified
     file passes base text hygiene; the candidate's own `Governance & Rust Checks` job validates
     self-consistency between the new scanner and new rules before merge.
   - **Repository data files inspected by base `xtask hygiene`:** Structural files read by
     `run_hygiene_with_policy` against `--root` (`.cargo/config.toml`, `ci/gates.toml`,
     `governance/ownership.toml`, `.github/CODEOWNERS`) must remain backward-compatible with the
     current `main` scanner. Incompatible schema changes to those files must use an expand-and-contract
     two-PR sequence: land tolerant parser support in `xtask` on `main` first, then migrate the
     data file in a subsequent pull request.
4. **Technical Compound Exemption Directive (`technical_compound_exemption`):**
   - **Enforcement scope:** Actively consumed by single-letter qualifier matching in
     `xtask/src/hygiene/` strictly for exact cross-token single-line code contexts (`<prefix>: CStr`,
     `<prefix>: BTreeSet<String>`, `<prefix> -> CStr`, `<prefix>, BTreeSet<String>`, assignment `=`,
     and balanced outer `<...>`/`[...]` forms). Glued intra-token identifiers (`<prefix>BTreeSet`),
     `::` path segments (`<prefix>::CStr`), bare prose (`<prefix> CStr`), multiline breaks, partial
     stems, and longer continuations (`BTreeSetHelper`) remain rejected.
   - **Grammar:** `ci/hygiene-rules.toml` lists exact lowercase ASCII segment sequences via
     `technical_compound_exemption = <single-letter>+<seg2>[+<seg3>...]`, where the leading
     segment is a single lowercase ASCII letter and every subsequent segment has length `>= 2` and
     contains only lowercase ASCII letters (`b+tree+set`, `b+tree+map`, `c+str`, `c+string`,
     `v+table`). Standalone single-letter trailing segments (such as `b+tree+x`) and internal
     whitespace are rejected by the parser.
   - **Narrowing-only baseline invariant:** `TextHygienePolicy::enforces_baseline` requires every
     candidate policy's `technical_compound_exemptions` set to be a subset of the pinned baseline,
     `TextHygienePolicy::merge` never widens exemptions from `--extra-rules-file`, and automated
     tests verify both the compiled-in pinned set
     (`technical_compound_exemption_parser_baseline_narrowing_and_pinned_set` in
     `xtask/src/hygiene/tests/policy.rs`) and on-disk policy / CLI `--rules-file` narrowing,
     widening, and runtime matcher enforcement
     (`pinned_hygiene_rules_technical_compound_exemptions_match_exact_set` in
     `xtask/tests/governance.rs`), alongside `.github/CODEOWNERS` review on `ci/hygiene-rules.toml`.

## Alternatives Considered

- Direct push to `main` by execution agents: rejected (violates separation of duties).
- GitHub Actions CI as required authoritative check: rejected (candidate-loaded `on: pull_request`
  workflow scripts cannot be trusted with publication authority).

## Migration & Rollback

Publication remains disabled (`governance/gatekeeper.toml`) until bootstrap checks, ruleset
verification, and live baseline signatures are complete.

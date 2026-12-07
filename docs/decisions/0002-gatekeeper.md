# ADR-0002: Accountable Maintainers, Signed Publication, and Observed Protections

- **Status:** Ratified (amended by `ADR-0002-A1`)
- **Owner:** `lead`
- **Decision ID:** `ADR-0002`

## Decision

Munio separates four distinct responsibilities:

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

## Alternatives Considered

- Direct push to `main` by execution agents: rejected (violates separation of duties).
- GitHub Actions CI as required authoritative check: rejected (PR scripts cannot be trusted
  with publication authority).

## Migration & Rollback

Publication remains disabled (`governance/gatekeeper.toml`) until bootstrap checks, ruleset
verification, and live baseline signatures are complete.

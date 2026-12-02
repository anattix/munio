# ADR-0002: Accountable Maintainers, Signed Publication, and Observed Protections

- **Status:** Ratified
- **Owner:** `lead`
- **Decision ID:** `ADR-0002`

## Decision

Munio separates four distinct responsibilities:

1. **Single Human Principal (`lead`, `security`, `supply-chain`, `safety`, `legal`):** Romain
   Wager (`@romainwager`), bound in `governance/identities.toml`.
2. **Independent Maintainers (`maintainer-review`):** Two blind, credential-free AI lanes
   (`claudecode` and `codex`) operating on immutable frozen revisions.
3. **Delegated Publisher & Signer (`gatekeeper-service`):** `anattix-munio-gatekeeper` (App ID
   `5978459`), the sole expected source of the required `munio/gatekeeper` check.
4. **Observation & Audit (`observation-service`, `admin-collector`):** Separate read-only /
   GET-allowlisted identities verifying repository-level rulesets (`source_type = "Repository"`).

Actively exploited or embargoed security fixes may use `EMERGENCY-SEC` (one completed lane plus
signed `security` authorization, 72-hour deadline for the second lane).

## Alternatives Considered

- Direct push to `main` by execution agents: rejected (violates separation of duties).
- GitHub Actions CI as required authoritative check: rejected (PR scripts cannot be trusted
  with publication authority).

## Migration & Rollback

Publication remains disabled (`governance/gatekeeper.toml`) until bootstrap checks, ruleset
verification, and live baseline signatures are complete.

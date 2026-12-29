# Munio Governance

Munio is governed under the ratified **Governance Charter** ([docs/governance-charter.md](docs/governance-charter.md))
and Architecture Decision Records `ADR-0001` through `ADR-0006`.

## Principal & Role Accountability

- **Single Human Principal (`lead`, `security`, `supply-chain`, `safety`, `legal`):** Romain Wager
  (`@romainwager`), bound in `governance/identities.toml`. One human signature is one human
  authorization; specialist and legal gates additionally require recorded `qualified-advice`
  evidence.
- **Independent Maintainer Review (`maintainer-review`):** Independent, automated,
  credential-free maintainer verification operating on frozen source and policy in isolated
  environments. Normal merges require at least `2` independent reviews
  (`minimum_independent_reviews = 2` in `governance/gatekeeper.toml`, `ADR-0002-A1`), attested
  under the single global `munio-gatekeeper` authority alongside separate human principal
  authorization. `EMERGENCY-SEC` requires at least `1` of `2` independent reviews plus signed
  `security` authorization before merge, with the remaining independent review completed within
  72 hours (`xtask evidence-check` enforces the pre-merge partial-evidence deadline bound;
  post-merge 72-hour completion tracking and anchoring of the first emergency attestation are
  owned by the external `anattix-munio-gatekeeper` service).
- **Delegated Publisher & Signer (`gatekeeper-service`):** `anattix-munio-gatekeeper` (App ID
  `5978459`), responsible for posting the consolidated `munio/gatekeeper` check and executing
  signed merges and releases after verified authorization.
- **Metadata Publisher (`metadata-publisher`):** `anattix-munio-metadata-publisher`, a distinct
  non-gatekeeper GitHub App strictly limited to repository metadata maintenance (`metadata:read`,
  `issues:write`, `pull_requests:read`, `contents:read`), with zero `checks:*` or `statuses:*`
  authority and no required check context.
- **Observation & Audit (`observation-service`, `admin-collector`):** Separated read/observation
  identities verifying repository protection baselines against drift.

## Decision Records

- [ADR-0001: Topology and Bounded Contexts](docs/decisions/0001-topology.md)
- [ADR-0002: Accountable Maintainers, Signed Publication, and Observed Protections](docs/decisions/0002-gatekeeper.md)
- [ADR-0003: Continuous 0.1.x Compatibility Train](docs/decisions/0003-compatibility.md)
- [ADR-0004: Compiler Pin, Cargo Controls, and Unsafe Boundaries](docs/decisions/0004-rust.md)
- [ADR-0005: Dependency, Native-Code, License, and Patent Gates](docs/decisions/0005-supply-chain.md)
- [ADR-0006: Executable Quality Gates and Bounded Formal Verification](docs/decisions/0006-quality-proofs.md)

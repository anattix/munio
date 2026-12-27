## Summary
<!-- What changes and why. The PR title becomes the changelog line. -->
Closes #

## Classification
- Kind (exactly one): <!-- bug | feature | rfc | hardening | compliance | docs | refactor | test | dependency | flake -->
- Compatibility: <!-- none | additive | needs compatibility review -->
- Changelog: <!-- one line under [Unreleased], or "none" with the reason -->
- Backport requested: <!-- no | yes, with reason (a maintainer decides) -->

## Scope and risk
- Paths and components touched:
- Trust boundaries and security impact:
- Rollback trigger and procedure:

## Verification evidence
- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`
- [ ] `cargo nextest run --workspace --all-features --locked --profile ci`
- [ ] `cargo test --workspace --doc --locked --all-features`
- [ ] `cargo xtask policy-check` and `cargo xtask hygiene --rules-file ci/hygiene-rules.toml`
- [ ] `cargo deny --locked --offline --all-features check` and `cargo vet --locked`
- [ ] New or changed behavior is covered by tests, proofs or mutation-killing assertions

## Provenance and compliance
- [ ] Every commit is signed and carries `Signed-off-by:` (DCO)
- [ ] No credentials, private endpoints or personal data introduced
- [ ] Legal register and NOTICE updated if dependencies or bundled content changed

## Summary
- Linked Issue: #
- Ratified Architecture / ADR / RFC Reference:

## Scope & Risk Assessment
- Bounded contexts / paths touched:
- Trust boundaries / security impact:
- Rollback / recovery procedure:

## Verification Evidence
- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] `cargo nextest run --workspace --locked --profile ci`
- [ ] `cargo test --workspace --doc --locked`
- [ ] `cargo xtask policy-check`
- [ ] `cargo xtask hygiene`
- [ ] `cargo deny --all-features check`
- [ ] `cargo vet`

## Provenance & Compliance
- [ ] All commits are cryptographically signed and carry `Signed-off-by:` (DCO)
- [ ] Automated authoring / verification notes (if applicable):
- [ ] No private internal network endpoints or credentials introduced
- [ ] License / FTO / legal register updated if applicable (`governance/legal-register.toml`)

# Contributing to Munio

Thank you for your interest in Munio. All contributions are licensed under `Apache-2.0`.

## Requirements

1. **Developer Certificate of Origin (DCO) & Signed Commits:** Every commit must carry a
   `Signed-off-by:` trailer attesting contributor rights and be cryptographically signed.
2. **AI Disclosure:** Disclose any AI-assisted authoring or review in the pull request template.
3. **Rust `1.100.1` (`edition = "2024"`) Guardrails:**
   - Workspace default is `unsafe_code = "forbid"` (ADR-0004-A1).
   - No `.unwrap()`, `.expect()`, `panic!`, `todo!`, `unimplemented!`, or `dbg!` in handwritten
     code, including tests (`clippy.toml`).
   - Use `#[expect(..., reason = "...")]` instead of `#[allow(...)]`.
4. **Local Verification Before Opening a PR:**
   - `cargo fmt --all -- --check`
   - `cargo clippy --workspace --all-targets --locked -- -D warnings`
   - `cargo nextest run --workspace --locked --profile ci`
   - `cargo test --workspace --doc --locked`
   - `cargo xtask policy-check`
   - `cargo xtask hygiene`
   - `cargo deny --all-features check`
   - `cargo vet`
5. **External Imports & Compliance Content:** Never copy third-party benchmark prose or
   non-Apache code without a recorded entry in `governance/legal-register.toml` (`LEGAL-PACK-001`).

## Review & Publication Flow

Pull requests are reviewed independently by credential-free Maintainer lanes (`maintainer-review`)
and authorized by the single human principal (`lead`) before signed publication by the Gatekeeper
service (`ADR-0002`).

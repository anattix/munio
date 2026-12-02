# ADR-0003: Continuous 0.1.x Compatibility Train and Durable Decisions

- **Status:** Ratified
- **Owner:** `lead`
- **Decision ID:** `ADR-0003`

## Decision

Munio ships along a single continuous `0.1.x` compatibility series (`0.1.0`, `0.1.1`, ...,
`0.1.N`) with no planned `v2` rewrite. Protobuf, OpenAPI, CLI JSON, and bundle contracts evolve
additively only; retired fields are reserved and unknown optional members round-trip as inert
data.

Once `0.1.0` is cut (after `RFC-0002` acceptance), Munio maintains wire and API compatibility
across the last three `0.1.x` releases and at least 180 days, whichever covers more releases.

## Alternatives Considered

- Fast-breaking `0.x` minors with a planned `v2` rewrite: rejected as incompatible with
  hospital and public-infrastructure fleet operations.

## Migration & Rollback

Any incompatible wire or API delta fails `cargo-semver-checks` and contract conformance gates
and must be reverted or reworked into an additive change before release.

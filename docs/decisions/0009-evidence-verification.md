# ADR-0009: Evidence Verification CLI Fail-Closed Contract and Signature Contexts

- **Status:** Ratified
- **Owner:** `lead`
- **Decision ID:** `ADR-0009`

## Decision

Munio enforces fail-closed authentication semantics on the `munio self evidence verify` CLI surface,
accepts canonical Evidence `0.2` records exclusively, and isolates outer-record signature
authentication through `munio_evidence::verifier::SignatureContext`.

### 1. Fail-Closed CLI Contract (`munio self evidence verify`)

Command syntax:

```text
munio self evidence verify [--schema-only] [--ocsf] [--] <path|->
```

- **Default mode (without `--schema-only`):** Because local trust-root-backed cryptographic
  signature verification is not yet wired into `munio-cli`, invoking `munio self evidence verify`
  without `--schema-only` fails closed immediately after argument syntax validation:
  - Exit code: `7` (`MunioExitCode::PolicyRefused`).
  - `stdout`: empty (no JSON payload emitted).
  - `stderr`: `error [signature_verification_unavailable]: cryptographic signature verification requires configured trust roots; pass --schema-only to perform unauthenticated structural validation`.
  - Automation checking exit status can therefore never mistake unauthenticated schema validation
    for cryptographic authentication.
- **Explicit unauthenticated validation (`--schema-only`):** Callers opting into structural and
  semantic schema validation (plus optional `--ocsf` projection) must pass `--schema-only`:
  - `0` (`Ok`): Input passes canonical Evidence `0.2` schema validation. Emits a single canonical
    MCJ-1 JSON line on `stdout` carrying `"status":"schema_valid_unauthenticated"`,
    `"authenticated":false`, `"signature_verification":"unverified_schema_only"`, and
    `"schema_version":"0.2"`.
  - `1` (`GeneralError`): I/O or canonical JSON encoding error. Emits diagnostic text on `stderr`
    and no JSON response on `stdout`.
  - `2` (`UsageError`): Invalid CLI syntax, duplicate `--schema-only` or `--ocsf`, unknown flag, or
    missing/extra positional operand. Emits diagnostic text on `stderr` and nothing on `stdout`.
  - `3` (`ValidationError`): Non-regular input path, input exceeding the size cap, missing or
    unsupported `schema_version`, or Evidence `0.2` schema/contract failure (`error [<code>]: ...`
    on `stderr`, empty `stdout`).
  - `4` (`NotFound`): Input file path does not exist (`stderr` only, empty `stdout`).

### 2. Cryptographic Signature Context and Reference Policy (`SignatureContext`, `PinnedSignaturePolicy`)

`munio_evidence::verifier::SignatureContext` is `#[non_exhaustive]` with:

- `SignatureContext::OuterRecord` (`"outer_record"`): Outer signature on a canonical Evidence `0.2`
  record. Payload is `DOMAIN_EVIDENCE_OUTER_SIGNING_V1` concatenated with canonical MCJ-1 JSON
  where `"signature"` retains only `{"algorithm": ..., "signer": ...}` (excluding `"digest"` and
  `"value"`).

**Reference signature policy (`PinnedSignaturePolicy`):**
- `munio_evidence::verifier::PinnedSignaturePolicy` (backed by a caller-supplied
  `SignatureVerificationBackend`) is keyed by `(SignatureContext, signer)` and pins each signer's
  allowed algorithm and public key.
- Domain-tag framing is enforced directly on `signing_payload`: `SignatureContext::OuterRecord`
  requires a non-empty body prefixed by `DOMAIN_EVIDENCE_OUTER_SIGNING_V1`.
- `SignatureVerificationBackend::validate_public_key` is a required trait method with no default
  implementation so every backend explicitly validates public key encodings at registration time
  (rejecting malformed, non-canonical, or empty keys with
  `SignaturePolicyError::InvalidPublicKey` or `SignaturePolicyError::EmptyPublicKey`).
- Duplicate `(context, signer)` registrations fail closed with
  `SignaturePolicyError::DuplicateBinding`, and algorithm relabelling fails closed with
  `EvidenceError::SignatureVerificationFailed`.
- For imported canonical `0.2` records (`authority.origin == "imported"`),
  `import_provenance.source_contract_version` must be `"0.2"` and
  `import_provenance.original_signature_check` accepts `"unverifiable"` only; `"failed"` fails
  closed with `EvidenceError::OriginalSignatureFailed`, while `"verified"` and any other value
  fail closed with `EvidenceError::SchemaViolation`.

### 3. Diagnostic-Code Naming Convention

Evidence diagnostics (`EvidenceError::code()` and CLI evidence gates such as
`signature_verification_unavailable`) use lowercase `snake_case`. Support-profile diagnostics
(`TargetError::code()`) use lowercase `kebab-case` (cross-referenced in `ADR-0008`).

## Alternatives Considered

- Allowing `munio self evidence verify` to exit `0` without `--schema-only` while setting
  `"authenticated": false` in JSON output: rejected because shell scripts and pipelines inspecting
  only exit status would conflate schema acceptance with signature authentication.
- Renaming the subcommand to `self evidence validate` permanently: rejected because `self evidence
  verify` is the target authenticated CLI surface; requiring explicit `--schema-only` preserves the
  command path while failing closed until trust-root verification is enabled.

## Migration & Rollback

When trust-root-backed cryptographic verification is wired into `munio-cli`, `self evidence verify`
without `--schema-only` will transition from `PolicyRefused` to full authenticated verification
(`authenticated: true`) while `--schema-only` remains an explicit opt-in for offline structural
validation.

# ADR-0009: Evidence Verification CLI Fail-Closed Contract and Signature Contexts

- **Status:** Ratified
- **Owner:** `lead`
- **Decision ID:** `ADR-0009`

## Decision

Munio enforces fail-closed authentication semantics on the `munio self evidence verify` CLI surface
and explicit context separation in `munio_evidence::verifier::SignatureContext`.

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
  - `0` (`Ok`): Input passes Evidence 0.2 or read-only legacy 0.1 schema validation. Emits a single
    canonical MCJ-1 JSON line on `stdout` carrying `"status":"schema_valid_unauthenticated"`,
    `"authenticated":false`, and `"signature_verification":"unverified_schema_only"`.
  - `1` (`GeneralError`): I/O or canonical JSON encoding error. Emits diagnostic text on `stderr`
    and no JSON response on `stdout`.
  - `2` (`UsageError`): Invalid CLI syntax, duplicate `--schema-only` or `--ocsf`, unknown flag, or
    missing/extra positional operand. Emits diagnostic text on `stderr` and nothing on `stdout`.
  - `3` (`ValidationError`): Non-regular input path, input exceeding the size cap, or Evidence
    schema/contract failure (`error [<code>]: ...` on `stderr`, empty `stdout`).
  - `4` (`NotFound`): Input file path does not exist (`stderr` only, empty `stdout`).

### 2. Cryptographic Signature Context Separation (`SignatureContext`)

`munio_evidence::verifier::SignatureContext` is `#[non_exhaustive]` with three distinct contexts:

- `SignatureContext::OuterRecord` (`"outer_record"`): Outer signature on an Evidence 0.2 record.
  Payload is `DOMAIN_EVIDENCE_OUTER_SIGNING_V1` concatenated with canonical MCJ-1 JSON where
  `"signature"` retains only `{"algorithm": ..., "signer": ...}` (excluding `"digest"` and
  `"value"`).
- `SignatureContext::LegacyOuterRecord` (`"legacy_outer_record"`): Outer signature on a direct
  unadapted legacy 0.1 record verified via `verify_evidence_authenticated`. Payload is untagged
  canonical MCJ-1 JSON of the legacy 0.1 record with the entire `"signature"` member removed.
- `SignatureContext::EmbeddedLegacyOriginal` (`"embedded_legacy_original"`): Original legacy 0.1
  signature verified consistently both during legacy 0.1 -> 0.2 import adaptation
  (`adapt_legacy_01_to_02` when an original verifier is provided) and when authenticating
  `legacy_source.original_signature` inside an imported 0.2 record (`verify_evidence_authenticated`).
  Payload is untagged canonical MCJ-1 JSON of the decoded original legacy 0.1 record with
  `"signature"` removed. Using the same context at import and authentication guarantees that a
  policy distinguishing direct legacy records from imported historical archives behaves identically
  across import adaptation and verification.

Verifiers can therefore enforce distinct trust policies for current domain-separated 0.2 records
versus historical untagged 0.1 records based solely on `SignatureContext`.

**Legacy 0.1 key isolation and compatibility review:**
- Because historical 0.1 payloads are untagged canonical JSON for wire compatibility, deployments
  that still accept `SignatureContext::LegacyOuterRecord` or
  `SignatureContext::EmbeddedLegacyOriginal` **must** isolate dedicated historical 0.1 signing keys
  from 0.2 signing keys. Verifiers must reject historical 0.1 keys under
  `SignatureContext::OuterRecord` and reject 0.2 keys under legacy 0.1 contexts so an untagged 0.1
  signature can never be replayed across protocol versions.
- **Reference signature policy (`PinnedSignaturePolicy`):** `munio_evidence::verifier` provides
  `PinnedSignaturePolicy` (backed by a caller-supplied `SignatureVerificationBackend`), keyed by
  `(SignatureContext, signer)`, which pins each signer's allowed algorithm and public key inside
  physically isolated `SignatureKeyNamespace::Current02` (`OuterRecord`) and
  `SignatureKeyNamespace::Historical01` (`LegacyOuterRecord`, `EmbeddedLegacyOriginal`) tables
  (`SignatureKeyNamespace` is `#[non_exhaustive]`). Because legacy `0.1` wire signing payloads omit
  `"signature"`, `PinnedSignaturePolicy::register` enforces two configuration-time uniqueness rules
  over `SignatureVerificationBackend::canonical_key_identity`:
  1. **Cross-namespace isolation:** a canonical key identity bound in `Current02` can never be
     bound in `Historical01` (or vice versa), failing closed with `CrossNamespaceKeyReuse`.
  2. **Historical signer-key uniqueness:** within `Historical01` (across both `LegacyOuterRecord`
     and `EmbeddedLegacyOriginal`), a canonical key identity may belong to at most one signer
     identity. Registering the same historical key under a different signer fails closed with
     `HistoricalKeyAlreadyBound`, while registering the same signer identity and key across both
     historical contexts remains permitted.

  `SignatureVerificationBackend::canonical_key_identity` is a required trait method with no
  default implementation so every backend makes an explicit key-identity decision:
  - Backends whose verifier accepts only a single canonical wire encoding per public key validate
    the encoding (rejecting malformed or non-canonical keys with
    `SignaturePolicyError::InvalidPublicKey`) and may return `Ok(Cow::Borrowed(key.public_key()))`.
  - Backends whose underlying cryptographic verifier accepts multiple byte encodings for the same
    key (for example compressed versus uncompressed points or alternate DER/raw forms) must
    normalize equivalent encodings to one non-empty canonical byte sequence, or reject
    non-canonical encodings with `SignaturePolicyError::InvalidPublicKey`, so configuration-time
    cross-namespace isolation and historical signer uniqueness hold across all accepted encodings.
  With these invariants enforced, independent `signature.algorithm` or `signature.signer`
  relabelling fails closed with `SignatureVerificationFailed`.
- **Compatibility risk review date:** `2027-06-01` — re-evaluate retiring untagged legacy 0.1
  signature acceptance once historical 0.1 evidence archives have been migrated to signed 0.2
  envelopes.

### 3. `legacy_source` Member Policy and `unmapped_fields` Consistency

Inside `legacy_source`, validation enforces:

1. Reserved authority/observation members (`authority`, `original_authority`, `observation`,
   `original_observation`, `collection_metadata`) fail with `ReservedLegacySourceMember`.
2. Only documented standard members (`contract_version`, `original_bytes_b64`, `original_sha256`,
   `original_signature`, `unmapped_fields`, `critical_extensions`) and forward-compatible optional
   extension members prefixed with `x_` (with a non-empty suffix) are permitted; all other unknown
   members fail closed with `SchemaViolation`.
3. `legacy_source.unmapped_fields` is required, must be an array of strings, and must match the
   canonical sorted unmapped-field list recomputed from `original_bytes_b64`; any mismatch fails
   closed with `LegacyFieldMismatch { field: "legacy_source.unmapped_fields" }`.

### 4. Diagnostic-Code Naming Convention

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

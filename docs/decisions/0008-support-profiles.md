# ADR-0008: Support Profiles, Capability Resolver Precedence, and Limit Register

- **Status:** Ratified
- **Owner:** `lead`
- **Decision ID:** `ADR-0008`

## Decision

Munio governs platform and operating-mode support through a static register of 13 named support
profiles and a total, deterministic capability resolver (`crates/munio-support-profiles`). Every
`(capability, mode, support_profile)` triple resolves to one typed outcome (`supported`,
`partial`, or `not-supported`) or a typed fail-closed target/prerequisite error, with zero silent
no-ops.

### 1. Operating Modes and Named Support Profiles

Munio exposes three operating modes:

- `server`: Central server authority managing enrolled agents and connectors.
- `remote`: Agentless one-shot operator mode inheriting authority from an attached source.
- `self`: Single-host local authority mode operating on the local machine.

Nine broad OS matrix cells (`W-CL`, `W-SV`, `W-SC`, `VDI`, `L-PKG`, `L-IMG`, `MAC`, `K8S`, `PRE`)
refine into 13 named support profiles:

| Profile ID | OS Cell | Architectures | Tier | `self` Host | `remote` Target | Profile Limit |
|---|---|---|---|---|---|---|
| `SP-WIN-CL-X64` | `W-CL` | `x86_64` | Tier 1 with host tools | Yes | Yes | — |
| `SP-WIN-CL-ARM64` | `W-CL` | `aarch64` | Tier 1 with host tools | Yes | Yes | — |
| `SP-WIN-AGENT-I686` | `W-CL` | `i686` | Tier 1 without host tools | No | No | `LIM-SP-AGENT-ONLY` |
| `SP-WIN-SV-X64` | `W-SV` | `x86_64` | Tier 1 with host tools | Yes | Yes | — |
| `SP-WIN-SC-X64` | `W-SC` | `x86_64` | Tier 1 with host tools | No | Yes | — |
| `SP-VDI-MS` | `VDI` | `x86_64` | Tier 1 with host tools | No | Yes | — |
| `SP-LNX-PKG-X64` | `L-PKG` | `x86_64` | Tier 1 with host tools | Yes | Yes | — |
| `SP-LNX-PKG-ARM64` | `L-PKG` | `aarch64` | Tier 1 with host tools | Yes | Yes | — |
| `SP-LNX-IMG` | `L-IMG` | `x86_64`, `aarch64` | Tier 1 with host tools | No | Yes | — |
| `SP-MAC-ARM64` | `MAC` | `aarch64` | Tier 1 with host tools | Yes | Yes | — |
| `SP-MAC-X64` | `MAC` | `x86_64` | Tier 2 with host tools | No | No | `LIM-SP-MAC-X64-UNCLAIMED` |
| `SP-K8S` | `K8S` | `x86_64`, `aarch64` | API target | No | Yes | — |
| `SP-PRE-UEFI` | `PRE` | `x86_64` | External system | No | No | — |

#### Registered Release Floors

`discover_profile` maps raw `(os_family, release, edition, arch)` descriptors against the current
supported release register and fails closed with `TargetError::UnknownOsRelease` for unprofiled
releases:

- **Windows:** `windows-11` (`client`, `x86_64`/`aarch64`), `windows-10-32bit` (`client`, `i686`),
  `windows-server-2019` / `windows-server-2022` / `windows-server-2025` (`server-desktop` and
  `server-core`, `x86_64`), and `windows-11-multisession` / `windows-server-2022-vdi` /
  `windows-server-2025-vdi` (`vdi`, `x86_64`).
- **Linux:** `debian-12`, `debian-13`, `ubuntu-22.04`, `ubuntu-24.04`, `ubuntu-26.04`, `rhel-9`,
  and `rhel-10` (`pkg`, `x86_64`/`aarch64`), plus `bootc` and `rpm-ostree` (`image`,
  `x86_64`/`aarch64`).
- **macOS:** `macos-14`, `macos-15`, and `macos-26` (`desktop`, `aarch64`/`x86_64`).
- **Kubernetes:** `k8s-1.31`, `k8s-1.32`, `k8s-1.33`, `k8s-1.34`, `k8s-1.35`, and `k8s-1.36`
  (`cluster-api`, `x86_64`/`aarch64`).
- **Pre-OS UEFI:** `uefi-secure-boot` (`bare-metal`, `x86_64`).

### 2. Deterministic Resolver Precedence

For any registered capability (such as `MOD-011` for capability/support-profile resolution itself
or `INT-007` for external MDM integration), `resolve_triple` evaluates rules in strict order:

1. **Mode-level hard exclusion:** If the capability's cell for `mode` is `NotSupported` or
   `NotApplicable`, return `NotSupported { limit_id: mode_limit }`.
2. **OS-cell applicability:** A capability is OS-independent only when all 9 OS cells are
   `NotApplicable`. For OS-scoped capabilities, `NotSupported` returns
   `NotSupported { limit_id: None }` and `NotApplicable` returns
   `NotSupported { limit_id: Some("LIM-OS-NOT-APPLICABLE") }`.
3. **Profile host-role exclusion:** Applies regardless of whether a capability is OS-scoped or
   OS-independent. If `mode == self` and `!supports_self_host`, return `NotSupported` with
   `profile_limit_id` or `LIM-SP-NO-SELF-HOST`. If `mode == remote` and `!supports_remote_target`,
   return `NotSupported` with `profile_limit_id` or `LIM-SP-NO-REMOTE-TARGET`.
4. **External MDM prerequisite (`INT-007`) in `self` mode:** For every capability flagged
   `requires_mdm` evaluated in `self` mode on an applicable self-hostable profile (after the three
   preceding checks),
   the runtime `MdmPrerequisiteState` must be `Available`. All other states fail closed with
   `TargetError::MissingIntegrationPrerequisite { integration: "INT-007", code }`:
   - `Unknown` -> `mdm-prerequisite-unknown`
   - `ConnectorUnreachableOrOffline` -> `mdm-channel-unreachable`
   - `TargetUnenrolled` -> `mdm-enrolment-missing`
   - `PushCertificateExpired` -> `mdm-push-certificate-expired`
5. **Mode-level partial / inherited qualification:** `Partial` or `Inherited` mode cells return
   `Partial { limit_id: mode_limit.unwrap_or("LIM-MODE-PARTIAL") }`.
6. **Profile-wide partial qualification:** Applies regardless of whether a capability is OS-scoped
   or OS-independent. If `profile_limit_id` is set (`SP-WIN-AGENT-I686` or `SP-MAC-X64`), return
   `Partial { limit_id }`.
7. **OS-cell partial qualification:** If the profile's OS cell is `Partial`, return `Partial` with
   the profile's OS partial limit ID; otherwise return `Supported`.

### 3. Registered Wire Limit Identifiers

All wire `limit_id` tokens emitted by the resolver are stable, machine-readable identifiers:

- **Self-mode limits (`LIM-L-*`):**
  - `LIM-L-N-INFRA`: Requires server-side infrastructure unavailable in local `self` mode.
  - `LIM-L-N-MDM`: Requires server-side MDM orchestration unavailable in local `self` mode.
  - `LIM-L-N-MODULE`: Optional server module unavailable in local `self` mode.
  - `LIM-L-N-MSP`: Multi-tenant MSP delegation unavailable in single-host `self` mode.
  - `LIM-L-N-REACH`: Fleet-wide reachability / orchestration unavailable in `self` mode.
  - `LIM-L-P-CACHE`: Local content cache only; no fleet-wide peer distribution.
  - `LIM-L-P-LOCALHOST`: Scoped strictly to the local host in `self` mode.
  - `LIM-L-P-MDM`: Requires external MDM enrollment (`INT-007`) for local `self` enforcement.
  - `LIM-L-P-MDMCONN`: Requires an external MDM connector channel (`INT-007`).
  - `LIM-L-P-PORTAL`: Local self-service surface only; no central multi-user portal.
  - `LIM-L-P-TENANT`: Single local tenant scope only in `self` mode.
- **Remote-mode limits (`LIM-R-*`):**
  - `LIM-R-I-AUTHORITY`: Authority and tenancy are inherited from the attached source.
  - `LIM-R-N-AGENT`: Requires a persistent endpoint agent; unavailable agentlessly.
  - `LIM-R-N-AI`: Requires server-hosted advisory/assistant pipeline.
  - `LIM-R-N-MDM`: Requires server-hosted MDM channel.
  - `LIM-R-N-PERSISTENT`: Requires persistent background daemon state.
  - `LIM-R-P-CHANGE`: One-shot remote change application without continuous drift loop.
  - `LIM-R-P-FIRMWARE`: Bounded remote firmware inventory/update workflow.
  - `LIM-R-P-IMAGE`: Remote image provisioning requires external pre-OS/staging target.
  - `LIM-R-P-LEGACY`: Legacy protocol/surface bridge with bounded remote semantics.
  - `LIM-R-P-LIVEQUERY`: Ad-hoc remote query execution without persistent fleet cache.
  - `LIM-R-P-SESSION`: Ephemeral operator session scoped to the remote invocation.
  - `LIM-R-P-TARGETED`: Explicitly enumerated target list only; no dynamic fleet query.
  - `LIM-R-P-USER`: User-context operations bounded to active remote credentials.
- **Mode fallback limit (`LIM-MODE-*`):**
  - `LIM-MODE-PARTIAL`: Generic partial mode boundary when no narrower mode limit is declared.
- **OS-cell limits (`LIM-OS-*`):**
  - `LIM-OS-K8S-API-ONLY`: Kubernetes API surface only (no node OS agent semantics).
  - `LIM-OS-LNX-IMG-STAGING`: Image-mode Linux mutations stage into the next deployment tree.
  - `LIM-OS-LNX-PKG-PARTIAL`: Package-based Linux partial capability boundary.
  - `LIM-OS-MAC-MDM-PARTIAL`: macOS capability partially constrained by Apple MDM boundaries.
  - `LIM-OS-NOT-APPLICABLE`: OS-scoped capability is not applicable to this profile's OS cell.
  - `LIM-OS-PRE-UEFI-PARTIAL`: Pre-OS UEFI/BMC provisioning boundary.
  - `LIM-OS-VDI-GOLDEN-IMAGE`: Multi-session/non-persistent VDI requires golden-image workflow.
  - `LIM-OS-WIN-CL-PARTIAL`: Windows client partial capability boundary.
  - `LIM-OS-WIN-SC-NO-UI`: Windows Server Core lacks interactive desktop UI surfaces.
  - `LIM-OS-WIN-SV-PARTIAL`: Windows Server Desktop Experience partial capability boundary.
- **Profile limits (`LIM-SP-*`):**
  - `LIM-SP-AGENT-ONLY`: 32-bit Windows profile supports the endpoint agent only (no host tools).
  - `LIM-SP-MAC-X64-UNCLAIMED`: Intel macOS x86_64 runtime support is Tier 2 unclaimed.
  - `LIM-SP-NO-REMOTE-TARGET`: Named profile cannot serve as an agentless `remote` target.
  - `LIM-SP-NO-SELF-HOST`: Named profile cannot serve as a `self`-mode local authority host.

### 4. CLI Exit Code, Output, and Diagnostic Contract (`munio self capability resolve`)

- `0` (`Ok`): Resolution succeeded with `ResolutionOutcome::Supported` or `ResolutionOutcome::Partial`.
  Emits a single canonical MCJ-1 JSON line on `stdout` and nothing on `stderr`.
- `1` (`GeneralError`): I/O write failure, canonical JSON encoding failure, or fail-closed fallback
  for any unclassified future `#[non_exhaustive]` `TargetError` variant. Emits diagnostic text on
  `stderr` and no JSON response on `stdout`.
- `2` (`UsageError`): Invalid CLI syntax, unknown flag, duplicate flag, missing or empty option
  value (whether inline `--flag=` or separate `--flag ""`), unsupported `--mode` or `--mdm-state`,
  passing `--mdm-state` outside `--mode self`, or combining `--profile` with raw target descriptors.
  Emits diagnostic text on `stderr` and nothing on `stdout`.
- `4` (`NotFound`): Unknown capability identifier (`TargetError::UnknownCapability`) or unknown
  named support profile identifier (`TargetError::UnknownProfile`). Emits `error [<code>]: ...` on
  `stderr` with empty `stdout`.
- `7` (`PolicyRefused`):
  - Resolved `ResolutionOutcome::NotSupported`: emits the structured canonical MCJ-1 JSON response
    on `stdout` (including `outcome`, `limit_id`, `capability`, `mode`, `profile`) and exits `7`.
  - Unsupported target platform descriptors (`UnknownOsFamily`, `UnknownOsRelease`,
    `UnknownEdition`, `UnknownArchitecture`) or unsatisfied integration prerequisite
    (`MissingIntegrationPrerequisite`): emits `error [<code>]: ...` on `stderr` with empty
    `stdout` and exits `7`.

#### Diagnostic-Code Naming Convention

Machine-readable diagnostic codes inside `error [<code>]: ...` follow a per-domain convention:
`munio-support-profiles` emits lowercase `kebab-case` codes (for example, `unknown-capability`,
`unknown-profile`, `mdm-prerequisite-unknown`), whereas `munio-evidence` and evidence CLI gates
emit lowercase `snake_case` codes (for example, `invalid_json`, `unsupported_version`,
`signature_verification_unavailable`, documented in `ADR-0009`). Both conventions are stable wire
identifiers for their respective command families.

## Alternatives Considered

- Silently succeeding or falling back to a default profile on unknown targets: rejected because
  unknown platforms and missing MDM channels must fail closed with typed diagnostics.
- Returning `UnknownTarget` as an `Ok(ResolutionOutcome)` variant alongside `Err(TargetError)`:
  rejected because lookup/discovery failures already return typed `Err(TargetError)` variants,
  leaving an unreachable `Ok` variant that splits error handling across two channels.

## Migration & Rollback

Adding a new named support profile or capability updates the static catalog and its totality tests
atomically. Wire limit IDs and CLI exit codes follow the repository's compatibility guarantees in
`ADR-0003`.

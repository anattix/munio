//! Usage text, canonical MCJ-1 JSON emission, and structured error mapping.

use std::collections::BTreeMap;
use std::io::Write;

use munio_contracts::ids::{MunioExitCode, format_escaped_bounded};
use munio_contracts::mcj1::{JsonValue, MCJ1_MAX_SAFE_INT};
use munio_trust_anchor::TrustAnchorError;

use super::principal::MAX_DISPLAY_BYTES;
use super::{ApproverError, OutputFormat};

pub(super) fn emit_cli_error<Out: Write, ErrOut: Write>(
    format: OutputFormat,
    stdout: &mut Out,
    stderr: &mut ErrOut,
    exit_code: MunioExitCode,
    reason: &str,
    message: &str,
) -> MunioExitCode {
    match format {
        OutputFormat::Text => {
            let _ = writeln!(stderr, "error: {message}");
            exit_code
        }
        OutputFormat::Json => {
            let mut map = BTreeMap::new();
            map.insert(
                String::from("exit_code"),
                JsonValue::Int(i64::from(exit_code.code())),
            );
            map.insert(
                String::from("message"),
                JsonValue::String(message.to_owned()),
            );
            map.insert(String::from("reason"), JsonValue::String(reason.to_owned()));
            map.insert(
                String::from("status"),
                JsonValue::String(String::from("error")),
            );
            if emit_json_raw(stdout, stderr, &JsonValue::Object(map)) != MunioExitCode::Ok {
                return MunioExitCode::GeneralError;
            }
            exit_code
        }
    }
}

pub(super) fn json_non_negative_int<T, Out: Write, ErrOut: Write>(
    value: T,
    field: &str,
    format: OutputFormat,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> Result<JsonValue, MunioExitCode>
where
    i64: TryFrom<T>,
{
    match i64::try_from(value) {
        Ok(n) if (0..=MCJ1_MAX_SAFE_INT).contains(&n) => Ok(JsonValue::Int(n)),
        _ => Err(emit_cli_error(
            format,
            stdout,
            stderr,
            MunioExitCode::GeneralError,
            "json_encode_error",
            &format!("{field} exceeds canonical JSON safe integer range"),
        )),
    }
}

pub(super) fn write_stdout_line<Out: Write, ErrOut: Write>(
    stdout: &mut Out,
    stderr: &mut ErrOut,
    line: &str,
) -> Result<(), MunioExitCode> {
    if let Err(err) = writeln!(stdout, "{line}").and_then(|()| stdout.flush()) {
        let _ = writeln!(stderr, "error: failed to write output: {err}");
        return Err(MunioExitCode::GeneralError);
    }
    Ok(())
}

pub(super) fn write_committed_stdout_line<Out: Write, ErrOut: Write>(
    stdout: &mut Out,
    stderr: &mut ErrOut,
    line: &str,
    committed_summary: &str,
) -> MunioExitCode {
    if let Err(err) = writeln!(stdout, "{line}").and_then(|()| stdout.flush()) {
        let _ = writeln!(
            stderr,
            "error: reason=committed_output_failed {committed_summary} write_error={err}"
        );
        return MunioExitCode::GeneralError;
    }
    MunioExitCode::Ok
}

pub(super) fn emit_committed_json<Out: Write, ErrOut: Write>(
    out: &mut Out,
    stderr: &mut ErrOut,
    value: &JsonValue,
    committed_summary: &str,
) -> MunioExitCode {
    match value.to_canonical_string() {
        Ok(encoded) => write_committed_stdout_line(out, stderr, &encoded, committed_summary),
        Err(_) => {
            let detail = format!("{committed_summary} encode_error=canonical_json_encode_failed");
            let _ = writeln!(stderr, "error: reason=committed_output_failed {detail}");
            let _ = emit_cli_error(
                OutputFormat::Json,
                out,
                stderr,
                MunioExitCode::GeneralError,
                "committed_output_failed",
                &detail,
            );
            MunioExitCode::GeneralError
        }
    }
}

pub(super) fn committed_json_non_negative_int<Out: Write, ErrOut: Write>(
    value: u64,
    field: &str,
    out: &mut Out,
    stderr: &mut ErrOut,
    committed_summary: &str,
) -> Result<JsonValue, MunioExitCode> {
    match i64::try_from(value) {
        Ok(n) if (0..=MCJ1_MAX_SAFE_INT).contains(&n) => Ok(JsonValue::Int(n)),
        _ => {
            let detail = format!(
                "{committed_summary} encode_error={field}_exceeds_canonical_json_safe_int_range"
            );
            let _ = writeln!(stderr, "error: reason=committed_output_failed {detail}");
            let _ = emit_cli_error(
                OutputFormat::Json,
                out,
                stderr,
                MunioExitCode::GeneralError,
                "committed_output_failed",
                &detail,
            );
            Err(MunioExitCode::GeneralError)
        }
    }
}

#[cfg(feature = "bootstrap-empty-governance")]
macro_rules! bootstrap_usage_flag {
    () => {
        " [--bootstrap-allow-empty-governance-keys]"
    };
}

#[cfg(not(feature = "bootstrap-empty-governance"))]
macro_rules! bootstrap_usage_flag {
    () => {
        ""
    };
}

pub(super) const STANDALONE_USAGE: &str = concat!(
    "munio-approve — isolated approver and independent freshness-anchor host\n",
    "\n",
    "USAGE:\n",
    "  munio-approve help\n",
    "  munio-approve version [-o text|json]\n",
    "  munio-approve anchor init --anchor-dir <dir> --principal <id> (--exclude-principal <id>... | --allow-no-excluded-principals) --trust-config <path>",
    bootstrap_usage_flag!(),
    " [-o text|json]\n",
    "  munio-approve anchor status --anchor-dir <dir> [--tenant <uuid>] [--max-log-bytes <n>] [-o text|json]\n",
    "  munio-approve anchor inspect-log --anchor-dir <dir> --tenant <uuid> [--max-log-bytes <n>] [-o text|json]\n",
    "\n",
    "NOTES:\n",
    "  The standalone executable supports directory initialization and structural log inspection\n",
    "  (`anchor init`, `anchor status`, `anchor inspect-log`). Authenticated cryptographic log\n",
    "  verification (`anchor verify-log`) and pending high-water reconciliation\n",
    "  (`anchor reconcile-pending-highwater`) are available only via library integration with an\n",
    "  explicit SignatureVerifier (`run_os_with_verifier` / `run_os_with_context`).\n",
    "  Values beginning with `-` must be passed inline with `=` (for example `--anchor-dir=-name`);\n",
    "  separate `--flag -value` form is rejected to prevent mistaking a missing value for another flag.\n",
    "\n",
    "EXIT CODES:\n",
    "  0  ok\n",
    "  1  general error (I/O, unsupported platform, uncertain outcome, post-commit output failure)\n",
    "  2  usage error (invalid flags, malformed flag values including --principal, --exclude-principal, --tenant, and --max-log-bytes, or invalid arguments)\n",
    "  3  validation error (missing or malformed trust config, corrupt binding, unsafe ancestor permissions, missing/empty or invalid/tampered tenant log)\n",
    "  4  not found (missing anchor directory or high-water store)\n",
    "  6  conflict (rebind mismatch or lock contention)\n",
    "  7  policy refused (principal overlap, trust-config policy/key mismatch, rollback/freshness/sequence/compaction refusal)"
);

pub(super) const VERIFIER_USAGE: &str = concat!(
    "munio-approve — isolated approver and independent freshness-anchor host\n",
    "\n",
    "USAGE:\n",
    "  munio-approve help\n",
    "  munio-approve version [-o text|json]\n",
    "  munio-approve anchor init --anchor-dir <dir> --principal <id> (--exclude-principal <id>... | --allow-no-excluded-principals) --trust-config <path>",
    bootstrap_usage_flag!(),
    " [-o text|json]\n",
    "  munio-approve anchor status --anchor-dir <dir> [--tenant <uuid>] [--max-log-bytes <n>] [-o text|json]\n",
    "  munio-approve anchor inspect-log --anchor-dir <dir> --tenant <uuid> [--max-log-bytes <n>] [-o text|json]\n",
    "  munio-approve anchor verify-log --anchor-dir <dir> --tenant <uuid> --trust-config <path> (--high-water <dir> | --no-rollback-check) [--max-log-bytes <n>] [-o text|json]\n",
    "  munio-approve anchor reconcile-pending-highwater --anchor-dir <dir> --tenant <uuid> --high-water <dir> --trust-config <path> (--trusted-sequence <n> --trusted-digest <hex> | --abandon-uncommitted-manual-reset --authorization-ref <id> --operator-principal <id>) [--max-log-bytes <n>] [-o text|json]\n",
    "\n",
    "NOTES:\n",
    "  Values beginning with `-` must be passed inline with `=` (for example `--anchor-dir=-name`);\n",
    "  separate `--flag -value` form is rejected to prevent mistaking a missing value for another flag.\n",
    "  `verify-log` emits `governance_separation_enforced=<bool>` and a non-overlapping `verification_mode`:\n",
    "  `authenticated_governed_rollback_checked` or `authenticated_governed_without_rollback_check` when\n",
    "  governance separation is enforced, and `authenticated_bootstrap_rollback_checked` or\n",
    "  `authenticated_bootstrap_without_rollback_check` for bootstrap anchors.\n",
    "  Text output starts with `verified` and JSON sets `verified=true` ONLY when rollback checking\n",
    "  succeeded (`--high-water`); when `--no-rollback-check` is used, text starts with\n",
    "  `rollback_unchecked` and JSON sets `verified=false`, `authenticated=true`, `rollback_checked=false`.\n",
    "  `pinned_governance_trust_root_digest` reports the pinned governance trust-root keyset digest\n",
    "  matched against the bound anchor policy and verification context (not a per-entry proof).\n",
    "  `reconcile-pending-highwater` recovers a tenant wedged after a crash between recording\n",
    "  `.munio-highwater-pending` and installing `tenants/<tenant>.highwater`. Supply either an\n",
    "  externally attested `--trusted-sequence` and `--trusted-digest` (verifies the local anchor log\n",
    "  cryptographically against that floor and completes registration at the authenticated head), or\n",
    "  `--abandon-uncommitted-manual-reset --authorization-ref <id> --operator-principal <id>` ONLY\n",
    "  when no tenant anchor log file exists on disk, an independently protected external\n",
    "  reset-audit witness sink is attached to AnchorVerificationContext, and an incident/change\n",
    "  ticket authorizes a local operator-attested manual reset of uncommitted state (durably\n",
    "  recorded in hash-chained `.munio-highwater-reset-audit` and bound externally before clearing\n",
    "  `.munio-highwater-pending`). `--operator-principal` records CLI-asserted operator attribution\n",
    "  separately from the bound authority principal; authenticating the operator identity relies on\n",
    "  surrounding operational controls.\n",
    "\n",
    "EXIT CODES:\n",
    "  0  ok\n",
    "  1  general error (I/O, unsupported platform, uncertain outcome, post-commit output failure)\n",
    "  2  usage error (invalid flags, malformed flag values including --principal, --exclude-principal, --tenant, and --max-log-bytes, or invalid arguments)\n",
    "  3  validation error (missing or malformed trust config, corrupt binding, unsafe ancestor permissions, missing/empty or invalid/tampered tenant log)\n",
    "  4  not found (missing anchor directory or high-water store)\n",
    "  6  conflict (rebind mismatch or lock contention)\n",
    "  7  policy refused (principal overlap, trust-config policy/key mismatch, rollback/freshness/sequence/compaction refusal)"
);

pub(super) const fn usage_text(has_verifier: bool) -> &'static str {
    if has_verifier {
        VERIFIER_USAGE
    } else {
        STANDALONE_USAGE
    }
}

pub(super) fn write_usage<Out: Write, ErrOut: Write>(
    usage: &str,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> MunioExitCode {
    match write_stdout_line(stdout, stderr, usage) {
        Ok(()) => MunioExitCode::Ok,
        Err(code) => code,
    }
}

pub(super) fn parse_output_format(raw: &str) -> Result<OutputFormat, String> {
    match raw {
        "text" => Ok(OutputFormat::Text),
        "json" => Ok(OutputFormat::Json),
        other => Err(format!(
            "unsupported output format {}",
            format_escaped_bounded(other, MAX_DISPLAY_BYTES)
        )),
    }
}

pub(super) fn emit_json_raw<Out: Write, ErrOut: Write>(
    out: &mut Out,
    stderr: &mut ErrOut,
    value: &JsonValue,
) -> MunioExitCode {
    match value.to_canonical_string() {
        Ok(encoded) => match write_stdout_line(out, stderr, &encoded) {
            Ok(()) => MunioExitCode::Ok,
            Err(code) => code,
        },
        Err(_) => {
            let _ = writeln!(stderr, "error: failed to encode canonical JSON output");
            MunioExitCode::GeneralError
        }
    }
}

pub(super) fn emit_json<Out: Write, ErrOut: Write>(
    out: &mut Out,
    stderr: &mut ErrOut,
    value: &JsonValue,
) -> MunioExitCode {
    match value.to_canonical_string() {
        Ok(encoded) => match write_stdout_line(out, stderr, &encoded) {
            Ok(()) => MunioExitCode::Ok,
            Err(code) => code,
        },
        Err(_) => emit_cli_error(
            OutputFormat::Json,
            out,
            stderr,
            MunioExitCode::GeneralError,
            "json_encode_error",
            "failed to encode canonical JSON output",
        ),
    }
}

pub(super) fn map_approver_error_exit(err: &ApproverError) -> MunioExitCode {
    match err {
        ApproverError::InvalidPrincipal(_) | ApproverError::EmptyExcludedPrincipals => {
            MunioExitCode::ValidationError
        }
        ApproverError::PrincipalOverlap { .. }
        | ApproverError::UnboundAnchorKeys
        | ApproverError::UnboundGovernanceKeys
        | ApproverError::UnboundGovernanceTrustRoot
        | ApproverError::BootstrapEmptyGovernanceDisabled(_)
        | ApproverError::UnboundCryptoPolicy
        | ApproverError::UnboundCheckpointPolicy
        | ApproverError::TrustConfigKeyMismatch
        | ApproverError::TrustConfigGovernanceKeyMismatch
        | ApproverError::TrustConfigGovernanceTrustRootMismatch
        | ApproverError::GovernanceKeyOverlap
        | ApproverError::TrustConfigPolicyMismatch { .. }
        | ApproverError::TrustConfigProfileEpochMismatch { .. }
        | ApproverError::TrustConfigAssuranceLabelMismatch { .. }
        | ApproverError::TrustConfigCheckpointPolicyMismatch { .. }
        | ApproverError::InvalidVerificationContext(_)
        | ApproverError::InvalidCheckpointPolicy(_) => MunioExitCode::PolicyRefused,
        ApproverError::PrincipalMismatch { .. }
        | ApproverError::PrincipalExclusionMismatch { .. }
        | ApproverError::AllowEmptyExcludedMismatch { .. }
        | ApproverError::GovernanceSeparationMismatch { .. }
        | ApproverError::BoundEpochAnchorKeysMismatch { .. }
        | ApproverError::BoundProfileEpochMismatch { .. }
        | ApproverError::BoundAssuranceLabelMismatch { .. }
        | ApproverError::BoundGovernanceKeysMismatch { .. }
        | ApproverError::BoundGovernanceTrustRootMismatch
        | ApproverError::BoundCryptoPolicyMismatch { .. }
        | ApproverError::BoundCheckpointPolicyMismatch { .. } => MunioExitCode::Conflict,
        ApproverError::AnchorNotFound(_)
        | ApproverError::TrustAnchor(TrustAnchorError::HighWaterStoreMissing) => {
            MunioExitCode::NotFound
        }
        ApproverError::InvalidTrustConfig(_) | ApproverError::CorruptPrincipalBinding(_) => {
            MunioExitCode::ValidationError
        }
        ApproverError::TrustAnchor(TrustAnchorError::Conflict { .. }) => MunioExitCode::Conflict,
        ApproverError::TrustAnchor(TrustAnchorError::LockContention) => MunioExitCode::Conflict,
        ApproverError::TrustAnchor(
            TrustAnchorError::SequenceRegression { .. }
            | TrustAnchorError::SequenceJump { .. }
            | TrustAnchorError::HistoryCompacted { .. }
            | TrustAnchorError::ReplaySpanExceedsLimit { .. }
            | TrustAnchorError::StaleNonce
            | TrustAnchorError::MissingHighWaterRecord,
        ) => MunioExitCode::PolicyRefused,
        ApproverError::TrustAnchor(
            TrustAnchorError::Io(_)
            | TrustAnchorError::OutcomeUncertain(_)
            | TrustAnchorError::PostCommitSyncFailed(_)
            | TrustAnchorError::RollbackFailed { .. }
            | TrustAnchorError::UnsupportedPlatform(_),
        ) => MunioExitCode::GeneralError,
        ApproverError::TrustAnchor(_) => MunioExitCode::ValidationError,
        ApproverError::OutcomeUncertain(_) | ApproverError::Io(_) => MunioExitCode::GeneralError,
    }
}

pub(super) fn map_approver_error_reason(err: &ApproverError) -> &'static str {
    match err {
        ApproverError::InvalidPrincipal(_) => "invalid_principal",
        ApproverError::PrincipalOverlap { .. } => "principal_overlap",
        ApproverError::PrincipalMismatch { .. } => "principal_mismatch",
        ApproverError::PrincipalExclusionMismatch { .. } => "principal_exclusion_mismatch",
        ApproverError::EmptyExcludedPrincipals => "empty_excluded_principals",
        ApproverError::AllowEmptyExcludedMismatch { .. } => "allow_empty_excluded_mismatch",
        ApproverError::GovernanceSeparationMismatch { .. } => "governance_separation_mismatch",
        ApproverError::BoundEpochAnchorKeysMismatch { .. } => "bound_epoch_anchor_keys_mismatch",
        ApproverError::BoundProfileEpochMismatch { .. } => "bound_profile_epoch_mismatch",
        ApproverError::BoundAssuranceLabelMismatch { .. } => "bound_assurance_label_mismatch",
        ApproverError::UnboundAnchorKeys => "unbound_anchor_keys",
        ApproverError::UnboundGovernanceKeys => "unbound_governance_keys",
        ApproverError::UnboundGovernanceTrustRoot => "unbound_governance_trust_root",
        ApproverError::BootstrapEmptyGovernanceDisabled(_) => "bootstrap_empty_governance_disabled",
        ApproverError::BoundGovernanceKeysMismatch { .. } => "bound_governance_keys_mismatch",
        ApproverError::BoundGovernanceTrustRootMismatch => "bound_governance_trust_root_mismatch",
        ApproverError::UnboundCryptoPolicy => "unbound_crypto_policy",
        ApproverError::BoundCryptoPolicyMismatch { .. } => "bound_crypto_policy_mismatch",
        ApproverError::TrustConfigKeyMismatch => "trust_config_key_mismatch",
        ApproverError::TrustConfigGovernanceKeyMismatch => "trust_config_governance_key_mismatch",
        ApproverError::TrustConfigGovernanceTrustRootMismatch => {
            "trust_config_governance_trust_root_mismatch"
        }
        ApproverError::GovernanceKeyOverlap => "governance_key_overlap",
        ApproverError::TrustConfigPolicyMismatch { .. } => "trust_config_policy_mismatch",
        ApproverError::TrustConfigProfileEpochMismatch { .. } => {
            "trust_config_profile_epoch_mismatch"
        }
        ApproverError::TrustConfigAssuranceLabelMismatch { .. } => {
            "trust_config_assurance_label_mismatch"
        }
        ApproverError::UnboundCheckpointPolicy => "unbound_checkpoint_policy",
        ApproverError::BoundCheckpointPolicyMismatch { .. } => "bound_checkpoint_policy_mismatch",
        ApproverError::TrustConfigCheckpointPolicyMismatch { .. } => {
            "trust_config_checkpoint_policy_mismatch"
        }
        ApproverError::InvalidVerificationContext(_) => "invalid_verification_context",
        ApproverError::InvalidCheckpointPolicy(_) => "invalid_checkpoint_policy",
        ApproverError::AnchorNotFound(_) => "anchor_not_found",
        ApproverError::InvalidTrustConfig(_) => "invalid_trust_config",
        ApproverError::CorruptPrincipalBinding(_) => "corrupt_principal_binding",
        ApproverError::TrustAnchor(TrustAnchorError::InvalidInput(_)) => {
            "trust_anchor_invalid_input"
        }
        ApproverError::TrustAnchor(TrustAnchorError::SigningFailed) => {
            "trust_anchor_signing_failed"
        }
        ApproverError::TrustAnchor(TrustAnchorError::VerificationFailed(_)) => {
            "trust_anchor_verification_failed"
        }
        ApproverError::TrustAnchor(TrustAnchorError::StaleNonce) => "trust_anchor_stale_nonce",
        ApproverError::TrustAnchor(TrustAnchorError::TenantMismatch) => {
            "trust_anchor_tenant_mismatch"
        }
        ApproverError::TrustAnchor(TrustAnchorError::CoordinateMismatch) => {
            "trust_anchor_coordinate_mismatch"
        }
        ApproverError::TrustAnchor(TrustAnchorError::SequenceRegression { .. }) => {
            "trust_anchor_sequence_regression"
        }
        ApproverError::TrustAnchor(TrustAnchorError::SequenceJump { .. }) => {
            "trust_anchor_sequence_jump"
        }
        ApproverError::TrustAnchor(TrustAnchorError::Conflict { .. }) => "anchor_conflict",
        ApproverError::TrustAnchor(TrustAnchorError::EpochExhausted) => {
            "trust_anchor_epoch_exhausted"
        }
        ApproverError::TrustAnchor(TrustAnchorError::ChainBroken { .. }) => {
            "trust_anchor_chain_broken"
        }
        ApproverError::TrustAnchor(TrustAnchorError::LockContention) => "anchor_lock_contention",
        ApproverError::TrustAnchor(TrustAnchorError::CorruptLog(_)) => "trust_anchor_corrupt_log",
        ApproverError::TrustAnchor(TrustAnchorError::UnsafeAncestorPermissions(_)) => {
            "unsafe_ancestor_permissions"
        }
        ApproverError::TrustAnchor(TrustAnchorError::HardLinkedEntry(_)) => {
            "trust_anchor_hard_linked_entry"
        }
        ApproverError::TrustAnchor(TrustAnchorError::MissingHighWaterRecord) => {
            "trust_anchor_missing_high_water_record"
        }
        ApproverError::TrustAnchor(TrustAnchorError::HighWaterStoreMissing) => {
            "high_water_store_not_found"
        }
        ApproverError::TrustAnchor(TrustAnchorError::CapacityExceeded(_)) => {
            "trust_anchor_capacity_exceeded"
        }
        ApproverError::TrustAnchor(TrustAnchorError::ReplaySpanExceedsLimit { .. }) => {
            "trust_anchor_replay_span_exceeds_limit"
        }
        ApproverError::TrustAnchor(TrustAnchorError::NonceQuotaExhausted) => {
            "trust_anchor_nonce_quota_exhausted"
        }
        ApproverError::TrustAnchor(TrustAnchorError::HistoryCompacted { .. }) => {
            "trust_anchor_history_compacted"
        }
        ApproverError::TrustAnchor(TrustAnchorError::Io(_)) => "io_error",
        ApproverError::TrustAnchor(TrustAnchorError::OutcomeUncertain(_)) => {
            "anchor_outcome_uncertain"
        }
        ApproverError::TrustAnchor(TrustAnchorError::PostCommitSyncFailed(_)) => {
            "post_commit_sync_failed"
        }
        ApproverError::TrustAnchor(TrustAnchorError::RollbackFailed { .. }) => "rollback_failed",
        ApproverError::TrustAnchor(TrustAnchorError::UnsupportedPlatform(_)) => {
            "unsupported_platform"
        }
        ApproverError::TrustAnchor(_) => "trust_anchor_error",
        ApproverError::OutcomeUncertain(_) => "approver_outcome_uncertain",
        ApproverError::Io(_) => "io_error",
    }
}

pub(super) fn emit_approver_error<Out: Write, ErrOut: Write>(
    format: OutputFormat,
    stdout: &mut Out,
    stderr: &mut ErrOut,
    err: &ApproverError,
) -> MunioExitCode {
    emit_cli_error(
        format,
        stdout,
        stderr,
        map_approver_error_exit(err),
        map_approver_error_reason(err),
        &err.to_string(),
    )
}

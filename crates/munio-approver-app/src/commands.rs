//! Subcommand handlers for `version`, `anchor init`, `status`, `inspect-log`, `verify-log`, and
//! `reconcile-pending-highwater`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::{MunioExitCode, PrincipalId, TenantId, format_escaped_bounded};
use munio_contracts::mcj1::JsonValue;
use munio_crypto::verify::TrustedComponentKey;
use munio_trust_anchor::{
    AnchorCryptoPolicy, COMPILED_RESTRICTED_FEATURES, DEFAULT_MAX_LOG_BYTES,
    FileTenantHighWaterStore, PendingHighWaterEvidence, PendingHighWaterReconciliationAction,
    TenantHighWater, TenantHighWaterStore, TrustAnchorError, inspect_tenant_log_under_lock,
    reconcile_pending_high_water_under_lock, verify_tenant_log_authenticated_under_lock,
    verify_tenant_log_snapshot_without_rollback_check_under_lock,
};

use super::args::{
    ensure_flag_unset, is_standalone_help, os_arg_to_str, parse_max_log_bytes,
    parse_positive_sequence, reject_inline_flag_value, requested_output_format, split_flag_arg,
    take_flag_path, take_flag_str,
};
use super::output::{
    committed_json_non_negative_int, emit_approver_error, emit_cli_error, emit_committed_json,
    emit_json, json_non_negative_int, parse_output_format, write_committed_stdout_line,
    write_stdout_line, write_usage,
};
use super::principal::{
    AnchorVerificationContext, ApproverPrincipalConfig, BoundCheckpointPolicy, BoundGovernanceKey,
    BoundGovernanceTrustRoot, MAX_DISPLAY_BYTES, ParsedTrustConfig, bind_anchor_principal_detailed,
    bound_epoch_anchor_keys_to_json, load_trust_config, lock_anchor_dir_exclusive_for_approver,
    lock_anchor_dir_shared_for_approver, read_bound_principal_policy_unlocked,
};
use super::{ApproverError, OutputFormat};

pub(super) fn validate_trust_config_keys(
    trust_cfg: &ParsedTrustConfig,
    governance_separation_enforced: bool,
) -> Result<(), ApproverError> {
    if trust_cfg.epoch_trusted_keys.is_empty() {
        return Err(ApproverError::InvalidTrustConfig(
            "trust config epoch_trusted_keys must not be empty",
        ));
    }
    if governance_separation_enforced && trust_cfg.governance_trust_root_binding.is_none() {
        return Err(ApproverError::InvalidTrustConfig(
            "trust config must include governance_trust_root when governance separation is enforced",
        ));
    }
    let expected_algs = trust_cfg.suite.component_algorithms();
    let check_suite_order = |keys: &[TrustedComponentKey]| {
        keys.len() == expected_algs.len()
            && keys
                .iter()
                .zip(expected_algs.iter())
                .all(|(key, &alg)| key.algorithm == alg)
    };
    let effective_gov_keys = trust_cfg.all_governance_keys();
    if governance_separation_enforced && effective_gov_keys.is_empty() {
        return Err(ApproverError::InvalidTrustConfig(
            "trust config must include governance keys when governance separation is enforced",
        ));
    }
    let mut policy = AnchorCryptoPolicy::genesis(trust_cfg.profile, trust_cfg.suite)
        .with_governance_keys(&effective_gov_keys);
    if !governance_separation_enforced {
        #[cfg(feature = "bootstrap-empty-governance")]
        {
            policy = policy.with_bootstrap_empty_governance_keys();
        }
        #[cfg(not(feature = "bootstrap-empty-governance"))]
        {
            let _ = &mut policy;
            return Err(ApproverError::BootstrapEmptyGovernanceDisabled(
                "bootstrap empty-governance mode requires the non-default bootstrap-empty-governance feature",
            ));
        }
    }
    for entry in &trust_cfg.epoch_trusted_keys {
        if !check_suite_order(&entry.trusted_keys) {
            return Err(ApproverError::InvalidTrustConfig(
                "trust config epoch_trusted_keys must match suite component algorithms in exact order",
            ));
        }
        policy
            .ensure_key_separation(&entry.trusted_keys)
            .map_err(|_| ApproverError::GovernanceKeyOverlap)?;
    }
    Ok(())
}

pub(super) const COMPILED_SECURITY_FEATURES: &[&str] = COMPILED_RESTRICTED_FEATURES;

pub(super) fn format_compiled_features_text(features: &[&str]) -> String {
    if features.is_empty() {
        String::from("none")
    } else {
        features.join(",")
    }
}

pub(super) const fn authenticated_verification_mode(
    governance_separation_enforced: bool,
    rollback_checked: bool,
) -> &'static str {
    match (governance_separation_enforced, rollback_checked) {
        (true, true) => "authenticated_governed_rollback_checked",
        (true, false) => "authenticated_governed_without_rollback_check",
        (false, true) => "authenticated_bootstrap_rollback_checked",
        (false, false) => "authenticated_bootstrap_without_rollback_check",
    }
}

fn parse_non_nil_tenant_flag(raw: &str) -> Result<TenantId, String> {
    let tenant = TenantId::parse(raw).map_err(|err| format!("invalid --tenant: {err}"))?;
    if tenant.is_nil() {
        return Err(String::from(
            "invalid --tenant: tenant id must not be the nil UUID",
        ));
    }
    Ok(tenant)
}

pub(super) fn handle_version<Out: Write, ErrOut: Write>(
    args: &[OsString],
    usage: &str,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> MunioExitCode {
    if is_standalone_help(args) {
        return write_usage(usage, stdout, stderr);
    }
    let error_format = requested_output_format(args);
    let mut format: Option<OutputFormat> = None;
    let mut iter = args.iter();
    while let Some(raw_arg) = iter.next() {
        let (arg_cow, inline) = match split_flag_arg(raw_arg, error_format, stdout, stderr) {
            Ok(parts) => parts,
            Err(code) => return code,
        };
        let arg = arg_cow.as_ref();
        match arg {
            "--help" | "-h" => {
                if let Err(code) =
                    reject_inline_flag_value(inline, arg, error_format, stdout, stderr)
                {
                    return code;
                }
                return emit_cli_error(
                    error_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    "help flag must be passed alone without additional arguments",
                );
            }
            "-o" | "--output" => {
                if let Err(code) =
                    ensure_flag_unset(&format, "--output", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--output",
                    "--output value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                match parse_output_format(&val) {
                    Ok(fmt) => format = Some(fmt),
                    Err(msg) => {
                        return emit_cli_error(
                            error_format,
                            stdout,
                            stderr,
                            MunioExitCode::UsageError,
                            "usage_error",
                            &msg,
                        );
                    }
                }
            }
            flag => {
                let escaped = format_escaped_bounded(flag, MAX_DISPLAY_BYTES);
                return emit_cli_error(
                    error_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    &format!("unexpected argument {escaped}"),
                );
            }
        }
    }
    let version = env!("CARGO_PKG_VERSION");
    match format.unwrap_or(OutputFormat::Text) {
        OutputFormat::Text => {
            let features_text = format_compiled_features_text(COMPILED_SECURITY_FEATURES);
            match write_stdout_line(
                stdout,
                stderr,
                &format!("munio-approve {version} features={features_text}"),
            ) {
                Ok(()) => MunioExitCode::Ok,
                Err(code) => code,
            }
        }
        OutputFormat::Json => {
            let mut map = BTreeMap::new();
            map.insert(
                String::from("binary"),
                JsonValue::String(String::from("munio-approve")),
            );
            map.insert(
                String::from("version"),
                JsonValue::String(String::from(version)),
            );
            map.insert(
                String::from("compiled_features"),
                JsonValue::Array(
                    COMPILED_SECURITY_FEATURES
                        .iter()
                        .map(|&feature| JsonValue::String(String::from(feature)))
                        .collect(),
                ),
            );
            emit_json(stdout, stderr, &JsonValue::Object(map))
        }
    }
}

pub(super) fn handle_anchor<Out: Write, ErrOut: Write>(
    args: &[OsString],
    context: Option<AnchorVerificationContext<'_>>,
    usage: &str,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> MunioExitCode {
    let error_format = requested_output_format(args);
    let Some(sub_os) = args.first() else {
        let expected = if context.is_some() {
            "missing anchor subcommand (expected init, status, inspect-log, verify-log, or reconcile-pending-highwater)"
        } else {
            "missing anchor subcommand (expected init, status, or inspect-log)"
        };
        return emit_cli_error(
            error_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            expected,
        );
    };
    let sub = match os_arg_to_str(sub_os, "anchor subcommand", error_format, stdout, stderr) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match (sub, context) {
        ("help" | "--help" | "-h", _) => {
            if args.len() > 1 {
                return emit_cli_error(
                    error_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    "unexpected argument after help",
                );
            }
            write_usage(usage, stdout, stderr)
        }
        ("init", _) => handle_anchor_init(&args[1..], usage, stdout, stderr),
        ("status", _) => handle_anchor_status(&args[1..], usage, stdout, stderr),
        ("inspect-log", _) => handle_anchor_inspect_log(&args[1..], usage, stdout, stderr),
        ("verify-log", Some(verify_ctx)) => {
            handle_anchor_verify_log(&args[1..], verify_ctx, usage, stdout, stderr)
        }
        ("reconcile-pending-highwater", Some(verify_ctx)) => {
            handle_anchor_reconcile_pending_highwater(&args[1..], verify_ctx, usage, stdout, stderr)
        }
        (other, _) => {
            let escaped = format_escaped_bounded(other, MAX_DISPLAY_BYTES);
            emit_cli_error(
                error_format,
                stdout,
                stderr,
                MunioExitCode::UsageError,
                "usage_error",
                &format!("unknown anchor subcommand {escaped}"),
            )
        }
    }
}

pub(super) fn handle_anchor_init<Out: Write, ErrOut: Write>(
    args: &[OsString],
    usage: &str,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> MunioExitCode {
    if is_standalone_help(args) {
        return write_usage(usage, stdout, stderr);
    }
    let error_format = requested_output_format(args);
    let mut anchor_dir: Option<PathBuf> = None;
    let mut principal_raw: Option<String> = None;
    let mut excluded_raw: Vec<String> = Vec::new();
    let mut allow_no_excluded: Option<bool> = None;
    let mut bootstrap_allow_empty_gov: Option<bool> = None;
    let mut trust_config_path: Option<PathBuf> = None;
    let mut format: Option<OutputFormat> = None;
    let mut iter = args.iter();

    while let Some(raw_arg) = iter.next() {
        let (arg_cow, inline) = match split_flag_arg(raw_arg, error_format, stdout, stderr) {
            Ok(parts) => parts,
            Err(code) => return code,
        };
        let arg = arg_cow.as_ref();
        match arg {
            "--help" | "-h" => {
                if let Err(code) =
                    reject_inline_flag_value(inline, arg, error_format, stdout, stderr)
                {
                    return code;
                }
                return emit_cli_error(
                    error_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    "help flag must be passed alone without additional arguments",
                );
            }
            "--anchor-dir" => {
                if let Err(code) =
                    ensure_flag_unset(&anchor_dir, "--anchor-dir", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_path(
                    inline,
                    &mut iter,
                    "--anchor-dir",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                anchor_dir = Some(val);
            }
            "--principal" => {
                if let Err(code) =
                    ensure_flag_unset(&principal_raw, "--principal", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--principal",
                    "--principal value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                principal_raw = Some(val);
            }
            "--exclude-principal" => {
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--exclude-principal",
                    "--exclude-principal value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                excluded_raw.push(val);
            }
            "--allow-no-excluded-principals" => {
                if let Err(code) =
                    reject_inline_flag_value(inline, arg, error_format, stdout, stderr)
                {
                    return code;
                }
                if let Err(code) = ensure_flag_unset(
                    &allow_no_excluded,
                    "--allow-no-excluded-principals",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                allow_no_excluded = Some(true);
            }
            "--bootstrap-allow-empty-governance-keys" => {
                if let Err(code) =
                    reject_inline_flag_value(inline, arg, error_format, stdout, stderr)
                {
                    return code;
                }
                if let Err(code) = ensure_flag_unset(
                    &bootstrap_allow_empty_gov,
                    "--bootstrap-allow-empty-governance-keys",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                bootstrap_allow_empty_gov = Some(true);
            }
            "--trust-config" => {
                if let Err(code) = ensure_flag_unset(
                    &trust_config_path,
                    "--trust-config",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                let val = match take_flag_path(
                    inline,
                    &mut iter,
                    "--trust-config",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                trust_config_path = Some(val);
            }
            "-o" | "--output" => {
                if let Err(code) =
                    ensure_flag_unset(&format, "--output", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--output",
                    "--output value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                match parse_output_format(&val) {
                    Ok(fmt) => format = Some(fmt),
                    Err(msg) => {
                        return emit_cli_error(
                            error_format,
                            stdout,
                            stderr,
                            MunioExitCode::UsageError,
                            "usage_error",
                            &msg,
                        );
                    }
                }
            }
            other => {
                let escaped = format_escaped_bounded(other, MAX_DISPLAY_BYTES);
                return emit_cli_error(
                    error_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    &format!("unexpected argument {escaped}"),
                );
            }
        }
    }

    let output_format = format.unwrap_or(OutputFormat::Text);
    let Some(dir) = anchor_dir else {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "--anchor-dir is required",
        );
    };
    let Some(principal_str) = principal_raw else {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "--principal is required",
        );
    };
    let allow_empty_flag = allow_no_excluded.unwrap_or(false);
    if allow_empty_flag && !excluded_raw.is_empty() {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "--allow-no-excluded-principals cannot be combined with --exclude-principal",
        );
    }
    if !allow_empty_flag && excluded_raw.is_empty() {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "either --exclude-principal <id> or --allow-no-excluded-principals is required",
        );
    }
    let Some(cfg_path) = trust_config_path else {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "--trust-config is required",
        );
    };
    let principal = match PrincipalId::parse(&principal_str) {
        Ok(id) => id,
        Err(err) => {
            return emit_cli_error(
                output_format,
                stdout,
                stderr,
                MunioExitCode::UsageError,
                "usage_error",
                &format!("invalid --principal: {err}"),
            );
        }
    };
    let mut excluded = Vec::with_capacity(excluded_raw.len());
    let mut seen_excluded = BTreeSet::new();
    for raw in excluded_raw {
        match PrincipalId::parse(&raw) {
            Ok(id) => {
                if !seen_excluded.insert(id.clone()) {
                    return emit_cli_error(
                        output_format,
                        stdout,
                        stderr,
                        MunioExitCode::UsageError,
                        "usage_error",
                        &format!("duplicate --exclude-principal `{}`", id.as_str()),
                    );
                }
                excluded.push(id);
            }
            Err(err) => {
                return emit_cli_error(
                    output_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    &format!("invalid --exclude-principal: {err}"),
                );
            }
        }
    }
    let governance_separation_enforced = !bootstrap_allow_empty_gov.unwrap_or(false);
    let mut config = if allow_empty_flag {
        ApproverPrincipalConfig::new_allowing_empty_exclusions(principal)
    } else {
        match ApproverPrincipalConfig::new(principal, excluded) {
            Ok(cfg) => cfg,
            Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
        }
    };
    if !governance_separation_enforced {
        #[cfg(feature = "bootstrap-empty-governance")]
        {
            config = config.with_bootstrap_allow_empty_governance_keys();
        }
        #[cfg(not(feature = "bootstrap-empty-governance"))]
        {
            let _ = &mut config;
            return emit_approver_error(
                output_format,
                stdout,
                stderr,
                &ApproverError::BootstrapEmptyGovernanceDisabled(
                    "bootstrap empty-governance mode requires the non-default bootstrap-empty-governance feature",
                ),
            );
        }
    }
    let trust_cfg = match load_trust_config(&cfg_path) {
        Ok(cfg) => cfg,
        Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
    };
    if let Err(err) = validate_trust_config_keys(&trust_cfg, governance_separation_enforced) {
        return emit_approver_error(output_format, stdout, stderr, &err);
    }
    let effective_gov_keys = trust_cfg.all_governance_keys();
    let config = match config
        .with_bound_epoch_trusted_keys(&trust_cfg.epoch_trusted_keys)
        .and_then(|cfg| cfg.with_bound_trusted_governance_keys(&effective_gov_keys))
        .and_then(|cfg| cfg.with_bound_profile_epoch(trust_cfg.profile_epoch))
        .and_then(|cfg| cfg.with_bound_checkpoint_policy(trust_cfg.checkpoint_policy))
    {
        Ok(cfg) => {
            let cfg = cfg
                .with_bound_crypto_policy(trust_cfg.profile, trust_cfg.suite)
                .with_bound_observed_assurance_label(trust_cfg.observed_assurance_label);
            match &trust_cfg.governance_trust_root_binding {
                Some(binding) => cfg.with_bound_governance_trust_root(
                    BoundGovernanceTrustRoot::from_binding(binding),
                ),
                None => cfg,
            }
        }
        Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
    };
    // Pre-build JSON payload pieces that can fail canonical-JSON validation BEFORE mutating the
    // anchor directory on disk so JSON serialization failures cannot leave committed disk state
    // unreported.
    let prebuilt_init_json = if output_format == OutputFormat::Json {
        let bound_anchor_keys_json =
            match bound_epoch_anchor_keys_to_json(config.bound_epoch_anchor_keys()) {
                Ok(val) => val,
                Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
            };
        let bound_checkpoint_policy_json = match config.bound_checkpoint_policy() {
            Some(cp) => match cp.to_json_value() {
                Ok(val) => Some(val),
                Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
            },
            None => None,
        };
        let bound_gov_root_json = match config.bound_governance_trust_root() {
            Some(root) => match root.to_json_value() {
                Ok(val) => val,
                Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
            },
            None => JsonValue::Null,
        };
        Some((
            bound_anchor_keys_json,
            bound_checkpoint_policy_json,
            bound_gov_root_json,
        ))
    } else {
        None
    };
    match bind_anchor_principal_detailed(&dir, &config) {
        Ok((bound, newly_initialized)) => {
            let status_label = if newly_initialized {
                "initialized"
            } else {
                "already_bound"
            };
            let committed_summary = format!(
                "action=anchor_init_committed initialized={} principal={}",
                newly_initialized,
                bound.as_str()
            );
            match output_format {
                OutputFormat::Text => {
                    let msg = if newly_initialized {
                        format!(
                            "initialized anchor directory for principal {} allow_empty_excluded_principals={} governance_separation_enforced={} bound_anchor_epochs={}",
                            bound.as_str(),
                            config.allow_empty_excluded_principals(),
                            config.governance_separation_enforced(),
                            config.bound_epoch_anchor_keys().len()
                        )
                    } else {
                        format!(
                            "anchor directory already bound for principal {} allow_empty_excluded_principals={} governance_separation_enforced={} bound_anchor_epochs={}",
                            bound.as_str(),
                            config.allow_empty_excluded_principals(),
                            config.governance_separation_enforced(),
                            config.bound_epoch_anchor_keys().len()
                        )
                    };
                    if newly_initialized {
                        write_committed_stdout_line(stdout, stderr, &msg, &committed_summary)
                    } else {
                        match write_stdout_line(stdout, stderr, &msg) {
                            Ok(()) => MunioExitCode::Ok,
                            Err(code) => code,
                        }
                    }
                }
                OutputFormat::Json => {
                    let Some((
                        bound_anchor_keys_json,
                        bound_checkpoint_policy_json,
                        bound_gov_root_json,
                    )) = prebuilt_init_json
                    else {
                        return emit_cli_error(
                            output_format,
                            stdout,
                            stderr,
                            MunioExitCode::GeneralError,
                            "json_encode_error",
                            "missing prebuilt anchor init JSON payload",
                        );
                    };
                    let mut map = BTreeMap::new();
                    map.insert(
                        String::from("status"),
                        JsonValue::String(String::from(status_label)),
                    );
                    map.insert(
                        String::from("principal"),
                        JsonValue::String(bound.as_str().to_owned()),
                    );
                    map.insert(
                        String::from("allow_empty_excluded_principals"),
                        JsonValue::Bool(config.allow_empty_excluded_principals()),
                    );
                    map.insert(
                        String::from("governance_separation_enforced"),
                        JsonValue::Bool(config.governance_separation_enforced()),
                    );
                    let excluded_json = config
                        .excluded_principals()
                        .iter()
                        .map(|p| JsonValue::String(p.as_str().to_owned()))
                        .collect();
                    map.insert(
                        String::from("excluded_principals"),
                        JsonValue::Array(excluded_json),
                    );
                    map.insert(
                        String::from("bound_epoch_anchor_keys"),
                        bound_anchor_keys_json,
                    );
                    if let Some(cp_json) = bound_checkpoint_policy_json {
                        map.insert(String::from("bound_checkpoint_policy"), cp_json);
                    }
                    let bound_gov_keys_json = config
                        .bound_governance_keys()
                        .iter()
                        .map(BoundGovernanceKey::to_json_value)
                        .collect();
                    map.insert(
                        String::from("bound_governance_keys"),
                        JsonValue::Array(bound_gov_keys_json),
                    );
                    map.insert(
                        String::from("bound_governance_trust_root"),
                        bound_gov_root_json,
                    );
                    let payload = JsonValue::Object(map);
                    if newly_initialized {
                        emit_committed_json(stdout, stderr, &payload, &committed_summary)
                    } else {
                        emit_json(stdout, stderr, &payload)
                    }
                }
            }
        }
        Err(err) => emit_approver_error(output_format, stdout, stderr, &err),
    }
}

pub(super) fn handle_anchor_status<Out: Write, ErrOut: Write>(
    args: &[OsString],
    usage: &str,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> MunioExitCode {
    if is_standalone_help(args) {
        return write_usage(usage, stdout, stderr);
    }
    let error_format = requested_output_format(args);
    let mut anchor_dir: Option<PathBuf> = None;
    let mut tenant_raw: Option<String> = None;
    let mut max_log_bytes: Option<u64> = None;
    let mut format: Option<OutputFormat> = None;
    let mut iter = args.iter();

    while let Some(raw_arg) = iter.next() {
        let (arg_cow, inline) = match split_flag_arg(raw_arg, error_format, stdout, stderr) {
            Ok(parts) => parts,
            Err(code) => return code,
        };
        let arg = arg_cow.as_ref();
        match arg {
            "--help" | "-h" => {
                if let Err(code) =
                    reject_inline_flag_value(inline, arg, error_format, stdout, stderr)
                {
                    return code;
                }
                return emit_cli_error(
                    error_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    "help flag must be passed alone without additional arguments",
                );
            }
            "--anchor-dir" => {
                if let Err(code) =
                    ensure_flag_unset(&anchor_dir, "--anchor-dir", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_path(
                    inline,
                    &mut iter,
                    "--anchor-dir",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                anchor_dir = Some(val);
            }
            "--tenant" => {
                if let Err(code) =
                    ensure_flag_unset(&tenant_raw, "--tenant", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--tenant",
                    "--tenant value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                tenant_raw = Some(val);
            }
            "--max-log-bytes" => {
                if let Err(code) = ensure_flag_unset(
                    &max_log_bytes,
                    "--max-log-bytes",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--max-log-bytes",
                    "--max-log-bytes value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                let limit = match parse_max_log_bytes(&val, error_format, stdout, stderr) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                max_log_bytes = Some(limit);
            }
            "-o" | "--output" => {
                if let Err(code) =
                    ensure_flag_unset(&format, "--output", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--output",
                    "--output value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                match parse_output_format(&val) {
                    Ok(fmt) => format = Some(fmt),
                    Err(msg) => {
                        return emit_cli_error(
                            error_format,
                            stdout,
                            stderr,
                            MunioExitCode::UsageError,
                            "usage_error",
                            &msg,
                        );
                    }
                }
            }
            other => {
                let escaped = format_escaped_bounded(other, MAX_DISPLAY_BYTES);
                return emit_cli_error(
                    error_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    &format!("unexpected argument {escaped}"),
                );
            }
        }
    }

    let output_format = format.unwrap_or(OutputFormat::Text);
    let Some(dir) = anchor_dir else {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "--anchor-dir is required",
        );
    };
    if max_log_bytes.is_some() && tenant_raw.is_none() {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "--max-log-bytes requires --tenant",
        );
    }
    let tenant = match tenant_raw {
        Some(raw_t) => match parse_non_nil_tenant_flag(&raw_t) {
            Ok(t) => Some(t),
            Err(msg) => {
                return emit_cli_error(
                    output_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "invalid_tenant",
                    &msg,
                );
            }
        },
        None => None,
    };
    let lock = match lock_anchor_dir_shared_for_approver(&dir) {
        Ok(lock) => lock,
        Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
    };
    let bound_policy = match read_bound_principal_policy_unlocked(lock.root_dir()) {
        Ok(policy) => policy,
        Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
    };
    let summary = if let Some(tenant) = tenant {
        match inspect_tenant_log_under_lock(
            &lock,
            &tenant,
            max_log_bytes.unwrap_or(DEFAULT_MAX_LOG_BYTES),
        ) {
            Ok(s) => Some(s),
            Err(err) => {
                let wrapped = ApproverError::TrustAnchor(err);
                return emit_approver_error(output_format, stdout, stderr, &wrapped);
            }
        }
    } else {
        None
    };

    match output_format {
        OutputFormat::Text => {
            if let Err(code) = write_stdout_line(
                stdout,
                stderr,
                &format!(
                    "principal={} allow_empty_excluded_principals={} governance_separation_enforced={} bound_anchor_epochs={}",
                    bound_policy.authority_principal().as_str(),
                    bound_policy.allow_empty_excluded_principals(),
                    bound_policy.governance_separation_enforced(),
                    bound_policy.bound_epoch_anchor_keys().len()
                ),
            ) {
                return code;
            }
            if let Some(s) = summary {
                let line = if s.log_present {
                    if let Some(latest) = &s.latest {
                        format!(
                            "tenant={} log_present=true entries={} latest_sequence={} authenticated=false verification_mode=structural_only",
                            s.tenant_id.as_str(),
                            s.entry_count,
                            latest.record.sequence
                        )
                    } else {
                        format!(
                            "tenant={} log_present=true entries={} authenticated=false verification_mode=structural_only",
                            s.tenant_id.as_str(),
                            s.entry_count
                        )
                    }
                } else {
                    format!(
                        "tenant={} log_present=false entries=0 authenticated=false verification_mode=structural_only",
                        s.tenant_id.as_str()
                    )
                };
                if let Err(code) = write_stdout_line(stdout, stderr, &line) {
                    return code;
                }
            }
            MunioExitCode::Ok
        }
        OutputFormat::Json => {
            let mut map = BTreeMap::new();
            map.insert(
                String::from("principal"),
                JsonValue::String(bound_policy.authority_principal().as_str().to_owned()),
            );
            map.insert(
                String::from("allow_empty_excluded_principals"),
                JsonValue::Bool(bound_policy.allow_empty_excluded_principals()),
            );
            map.insert(
                String::from("governance_separation_enforced"),
                JsonValue::Bool(bound_policy.governance_separation_enforced()),
            );
            let excluded_json = bound_policy
                .excluded_principals()
                .iter()
                .map(|p| JsonValue::String(p.as_str().to_owned()))
                .collect();
            map.insert(
                String::from("excluded_principals"),
                JsonValue::Array(excluded_json),
            );
            match bound_epoch_anchor_keys_to_json(bound_policy.bound_epoch_anchor_keys()) {
                Ok(val) => {
                    map.insert(String::from("bound_epoch_anchor_keys"), val);
                }
                Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
            }
            if let Some(cp) = bound_policy.bound_checkpoint_policy() {
                match cp.to_json_value() {
                    Ok(val) => {
                        map.insert(String::from("bound_checkpoint_policy"), val);
                    }
                    Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
                }
            }
            let bound_gov_keys_json = bound_policy
                .bound_governance_keys()
                .iter()
                .map(BoundGovernanceKey::to_json_value)
                .collect();
            map.insert(
                String::from("bound_governance_keys"),
                JsonValue::Array(bound_gov_keys_json),
            );
            let bound_gov_root_json = match bound_policy.bound_governance_trust_root() {
                Some(root) => match root.to_json_value() {
                    Ok(val) => val,
                    Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
                },
                None => JsonValue::Null,
            };
            map.insert(
                String::from("bound_governance_trust_root"),
                bound_gov_root_json,
            );
            if let Some(s) = summary {
                map.insert(
                    String::from("tenant"),
                    JsonValue::String(s.tenant_id.as_str().to_owned()),
                );
                map.insert(String::from("log_present"), JsonValue::Bool(s.log_present));
                map.insert(String::from("authenticated"), JsonValue::Bool(false));
                map.insert(
                    String::from("verification_mode"),
                    JsonValue::String(String::from("structural_only")),
                );
                let count = match json_non_negative_int(
                    s.entry_count,
                    "entries",
                    output_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                map.insert(String::from("entries"), count);
                if s.log_present
                    && let Some(latest) = s.latest
                {
                    let seq = match json_non_negative_int(
                        latest.record.sequence,
                        "latest_sequence",
                        output_format,
                        stdout,
                        stderr,
                    ) {
                        Ok(v) => v,
                        Err(code) => return code,
                    };
                    map.insert(String::from("latest_sequence"), seq);
                    map.insert(
                        String::from("latest_checkpoint_digest"),
                        JsonValue::String(latest.checkpoint_digest.to_hex()),
                    );
                }
            }
            emit_json(stdout, stderr, &JsonValue::Object(map))
        }
    }
}

pub(super) fn handle_anchor_inspect_log<Out: Write, ErrOut: Write>(
    args: &[OsString],
    usage: &str,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> MunioExitCode {
    if is_standalone_help(args) {
        return write_usage(usage, stdout, stderr);
    }
    let error_format = requested_output_format(args);
    let mut anchor_dir: Option<PathBuf> = None;
    let mut tenant_raw: Option<String> = None;
    let mut max_log_bytes: Option<u64> = None;
    let mut format: Option<OutputFormat> = None;
    let mut iter = args.iter();

    while let Some(raw_arg) = iter.next() {
        let (arg_cow, inline) = match split_flag_arg(raw_arg, error_format, stdout, stderr) {
            Ok(parts) => parts,
            Err(code) => return code,
        };
        let arg = arg_cow.as_ref();
        match arg {
            "--help" | "-h" => {
                if let Err(code) =
                    reject_inline_flag_value(inline, arg, error_format, stdout, stderr)
                {
                    return code;
                }
                return emit_cli_error(
                    error_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    "help flag must be passed alone without additional arguments",
                );
            }
            "--anchor-dir" => {
                if let Err(code) =
                    ensure_flag_unset(&anchor_dir, "--anchor-dir", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_path(
                    inline,
                    &mut iter,
                    "--anchor-dir",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                anchor_dir = Some(val);
            }
            "--tenant" => {
                if let Err(code) =
                    ensure_flag_unset(&tenant_raw, "--tenant", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--tenant",
                    "--tenant value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                tenant_raw = Some(val);
            }
            "--max-log-bytes" => {
                if let Err(code) = ensure_flag_unset(
                    &max_log_bytes,
                    "--max-log-bytes",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--max-log-bytes",
                    "--max-log-bytes value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                let limit = match parse_max_log_bytes(&val, error_format, stdout, stderr) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                max_log_bytes = Some(limit);
            }
            "-o" | "--output" => {
                if let Err(code) =
                    ensure_flag_unset(&format, "--output", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--output",
                    "--output value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                match parse_output_format(&val) {
                    Ok(fmt) => format = Some(fmt),
                    Err(msg) => {
                        return emit_cli_error(
                            error_format,
                            stdout,
                            stderr,
                            MunioExitCode::UsageError,
                            "usage_error",
                            &msg,
                        );
                    }
                }
            }
            other => {
                let escaped = format_escaped_bounded(other, MAX_DISPLAY_BYTES);
                return emit_cli_error(
                    error_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    &format!("unexpected argument {escaped}"),
                );
            }
        }
    }

    let output_format = format.unwrap_or(OutputFormat::Text);
    let Some(dir) = anchor_dir else {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "--anchor-dir is required",
        );
    };
    let Some(raw_t) = tenant_raw else {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "--tenant is required",
        );
    };
    let tenant = match parse_non_nil_tenant_flag(&raw_t) {
        Ok(t) => t,
        Err(msg) => {
            return emit_cli_error(
                output_format,
                stdout,
                stderr,
                MunioExitCode::UsageError,
                "invalid_tenant",
                &msg,
            );
        }
    };
    let lock = match lock_anchor_dir_shared_for_approver(&dir) {
        Ok(lock) => lock,
        Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
    };
    let bound_policy = match read_bound_principal_policy_unlocked(lock.root_dir()) {
        Ok(policy) => policy,
        Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
    };
    let bound = bound_policy.authority_principal();
    let governance_separation_enforced = bound_policy.governance_separation_enforced();
    match inspect_tenant_log_under_lock(
        &lock,
        &tenant,
        max_log_bytes.unwrap_or(DEFAULT_MAX_LOG_BYTES),
    ) {
        Ok(summary) => {
            if !summary.log_present {
                return emit_cli_error(
                    output_format,
                    stdout,
                    stderr,
                    MunioExitCode::ValidationError,
                    "tenant_log_missing",
                    &format!(
                        "tenant anchor log does not exist for {}",
                        summary.tenant_id.as_str()
                    ),
                );
            }
            if summary.entry_count == 0 {
                return emit_cli_error(
                    output_format,
                    stdout,
                    stderr,
                    MunioExitCode::ValidationError,
                    "tenant_log_empty",
                    &format!(
                        "tenant anchor log is empty for {}",
                        summary.tenant_id.as_str()
                    ),
                );
            }
            match output_format {
                OutputFormat::Text => match write_stdout_line(
                    stdout,
                    stderr,
                    &format!(
                        "structurally_consistent principal={} tenant={} entries={} governance_separation_enforced={} authenticated=false verification_mode=structural_only",
                        bound.as_str(),
                        summary.tenant_id.as_str(),
                        summary.entry_count,
                        governance_separation_enforced
                    ),
                ) {
                    Ok(()) => MunioExitCode::Ok,
                    Err(code) => code,
                },
                OutputFormat::Json => {
                    let mut map = BTreeMap::new();
                    map.insert(
                        String::from("structurally_consistent"),
                        JsonValue::Bool(true),
                    );
                    map.insert(String::from("authenticated"), JsonValue::Bool(false));
                    map.insert(
                        String::from("governance_separation_enforced"),
                        JsonValue::Bool(governance_separation_enforced),
                    );
                    map.insert(
                        String::from("verification_mode"),
                        JsonValue::String(String::from("structural_only")),
                    );
                    map.insert(
                        String::from("principal"),
                        JsonValue::String(bound.as_str().to_owned()),
                    );
                    map.insert(
                        String::from("tenant"),
                        JsonValue::String(summary.tenant_id.as_str().to_owned()),
                    );
                    let count = match json_non_negative_int(
                        summary.entry_count,
                        "entries",
                        output_format,
                        stdout,
                        stderr,
                    ) {
                        Ok(v) => v,
                        Err(code) => return code,
                    };
                    map.insert(String::from("entries"), count);
                    emit_json(stdout, stderr, &JsonValue::Object(map))
                }
            }
        }
        Err(err) => {
            let wrapped = ApproverError::TrustAnchor(err);
            emit_approver_error(output_format, stdout, stderr, &wrapped)
        }
    }
}

pub(super) fn handle_anchor_verify_log<Out: Write, ErrOut: Write>(
    args: &[OsString],
    verify_ctx: AnchorVerificationContext<'_>,
    usage: &str,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> MunioExitCode {
    if is_standalone_help(args) {
        return write_usage(usage, stdout, stderr);
    }
    let error_format = requested_output_format(args);
    let mut anchor_dir: Option<PathBuf> = None;
    let mut tenant_raw: Option<String> = None;
    let mut trust_config_path: Option<PathBuf> = None;
    let mut high_water_dir: Option<PathBuf> = None;
    let mut no_rollback_check: Option<bool> = None;
    let mut max_log_bytes: Option<u64> = None;
    let mut format: Option<OutputFormat> = None;
    let mut iter = args.iter();

    while let Some(raw_arg) = iter.next() {
        let (arg_cow, inline) = match split_flag_arg(raw_arg, error_format, stdout, stderr) {
            Ok(parts) => parts,
            Err(code) => return code,
        };
        let arg = arg_cow.as_ref();
        match arg {
            "--help" | "-h" => {
                if let Err(code) =
                    reject_inline_flag_value(inline, arg, error_format, stdout, stderr)
                {
                    return code;
                }
                return emit_cli_error(
                    error_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    "help flag must be passed alone without additional arguments",
                );
            }
            "--anchor-dir" => {
                if let Err(code) =
                    ensure_flag_unset(&anchor_dir, "--anchor-dir", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_path(
                    inline,
                    &mut iter,
                    "--anchor-dir",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                anchor_dir = Some(val);
            }
            "--tenant" => {
                if let Err(code) =
                    ensure_flag_unset(&tenant_raw, "--tenant", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--tenant",
                    "--tenant value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                tenant_raw = Some(val);
            }
            "--trust-config" => {
                if let Err(code) = ensure_flag_unset(
                    &trust_config_path,
                    "--trust-config",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                let val = match take_flag_path(
                    inline,
                    &mut iter,
                    "--trust-config",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                trust_config_path = Some(val);
            }
            "--high-water" => {
                if let Err(code) = ensure_flag_unset(
                    &high_water_dir,
                    "--high-water",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                let val = match take_flag_path(
                    inline,
                    &mut iter,
                    "--high-water",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                high_water_dir = Some(val);
            }
            "--no-rollback-check" => {
                if let Err(code) =
                    reject_inline_flag_value(inline, arg, error_format, stdout, stderr)
                {
                    return code;
                }
                if let Err(code) = ensure_flag_unset(
                    &no_rollback_check,
                    "--no-rollback-check",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                no_rollback_check = Some(true);
            }
            "--max-log-bytes" => {
                if let Err(code) = ensure_flag_unset(
                    &max_log_bytes,
                    "--max-log-bytes",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--max-log-bytes",
                    "--max-log-bytes value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                let limit = match parse_max_log_bytes(&val, error_format, stdout, stderr) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                max_log_bytes = Some(limit);
            }
            "-o" | "--output" => {
                if let Err(code) =
                    ensure_flag_unset(&format, "--output", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--output",
                    "--output value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                match parse_output_format(&val) {
                    Ok(fmt) => format = Some(fmt),
                    Err(msg) => {
                        return emit_cli_error(
                            error_format,
                            stdout,
                            stderr,
                            MunioExitCode::UsageError,
                            "usage_error",
                            &msg,
                        );
                    }
                }
            }
            other => {
                let escaped = format_escaped_bounded(other, MAX_DISPLAY_BYTES);
                return emit_cli_error(
                    error_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    &format!("unexpected argument {escaped}"),
                );
            }
        }
    }

    let output_format = format.unwrap_or(OutputFormat::Text);
    let Some(dir) = anchor_dir else {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "--anchor-dir is required",
        );
    };
    let Some(raw_t) = tenant_raw else {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "--tenant is required",
        );
    };
    let Some(cfg_path) = trust_config_path else {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "--trust-config is required",
        );
    };
    let allow_no_rollback = no_rollback_check.unwrap_or(false);
    if high_water_dir.is_some() && allow_no_rollback {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "--high-water cannot be combined with --no-rollback-check",
        );
    }
    if high_water_dir.is_none() && !allow_no_rollback {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "either --high-water or --no-rollback-check is required",
        );
    }
    let tenant = match parse_non_nil_tenant_flag(&raw_t) {
        Ok(t) => t,
        Err(msg) => {
            return emit_cli_error(
                output_format,
                stdout,
                stderr,
                MunioExitCode::UsageError,
                "invalid_tenant",
                &msg,
            );
        }
    };
    let lock = match lock_anchor_dir_shared_for_approver(&dir) {
        Ok(lock) => lock,
        Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
    };
    let bound_policy = match read_bound_principal_policy_unlocked(lock.root_dir()) {
        Ok(policy) => policy,
        Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
    };
    let prepared = match prepare_verified_anchor_inputs(&bound_policy, &cfg_path, &verify_ctx) {
        Ok(prepared) => prepared,
        Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
    };

    let hwm_store = match &high_water_dir {
        Some(hw_path) => {
            let open_res = match &verify_ctx.reset_audit_sink {
                Some(sink) => FileTenantHighWaterStore::open_readonly_with_reset_audit_sink(
                    hw_path,
                    Arc::clone(sink),
                ),
                None => FileTenantHighWaterStore::open_readonly(hw_path),
            };
            match open_res {
                Ok(store) => Some(store),
                Err(err) => {
                    let wrapped = ApproverError::TrustAnchor(err);
                    return emit_approver_error(output_format, stdout, stderr, &wrapped);
                }
            }
        }
        None => None,
    };

    let policy = match prepared.build_policy(&bound_policy, &verify_ctx) {
        Ok(policy) => policy,
        Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
    };
    let verify_result = if let Some(store) = hwm_store.as_ref() {
        verify_tenant_log_authenticated_under_lock(
            &lock,
            &tenant,
            &policy,
            &prepared.trust_cfg.epoch_trusted_keys,
            verify_ctx.verifier,
            max_log_bytes.unwrap_or(DEFAULT_MAX_LOG_BYTES),
            store as &dyn TenantHighWaterStore,
        )
        .map(|summary| VerifiedLogOutcome {
            tenant_id: summary.tenant_id,
            log_present: summary.log_present,
            entry_count: summary.entry_count,
            rollback_checked: summary.rollback_checked,
            high_water_sequence: summary.high_water_sequence,
            latest_beyond_high_water: summary.latest_beyond_high_water,
        })
    } else {
        verify_tenant_log_snapshot_without_rollback_check_under_lock(
            &lock,
            &tenant,
            &policy,
            &prepared.trust_cfg.epoch_trusted_keys,
            verify_ctx.verifier,
            max_log_bytes.unwrap_or(DEFAULT_MAX_LOG_BYTES),
        )
        .map(|summary| VerifiedLogOutcome {
            tenant_id: summary.tenant_id,
            log_present: summary.log_present,
            entry_count: summary.entry_count,
            rollback_checked: false,
            high_water_sequence: None,
            latest_beyond_high_water: false,
        })
    };
    match verify_result {
        Ok(outcome) => {
            if !outcome.log_present {
                return emit_cli_error(
                    output_format,
                    stdout,
                    stderr,
                    MunioExitCode::ValidationError,
                    "tenant_log_missing",
                    &format!(
                        "tenant anchor log does not exist for {}",
                        outcome.tenant_id.as_str()
                    ),
                );
            }
            if outcome.entry_count == 0 {
                return emit_cli_error(
                    output_format,
                    stdout,
                    stderr,
                    MunioExitCode::ValidationError,
                    "tenant_log_empty",
                    &format!(
                        "tenant anchor log is empty for {}",
                        outcome.tenant_id.as_str()
                    ),
                );
            }
            let bound = bound_policy.authority_principal();
            let governance_separation_enforced = bound_policy.governance_separation_enforced();
            let verification_mode = authenticated_verification_mode(
                governance_separation_enforced,
                outcome.rollback_checked,
            );
            match output_format {
                OutputFormat::Text => {
                    let pinned_digest = verify_ctx
                        .expected_trust_root
                        .map(|root| root.keyset_digest());
                    let line = format_verified_log_text_line(
                        bound,
                        &outcome,
                        governance_separation_enforced,
                        verification_mode,
                        pinned_digest,
                    );
                    match write_stdout_line(stdout, stderr, &line) {
                        Ok(()) => MunioExitCode::Ok,
                        Err(code) => code,
                    }
                }
                OutputFormat::Json => {
                    let mut map = BTreeMap::new();
                    map.insert(
                        String::from("verified"),
                        JsonValue::Bool(outcome.rollback_checked),
                    );
                    map.insert(String::from("authenticated"), JsonValue::Bool(true));
                    map.insert(
                        String::from("governance_separation_enforced"),
                        JsonValue::Bool(governance_separation_enforced),
                    );
                    map.insert(
                        String::from("verification_mode"),
                        JsonValue::String(String::from(verification_mode)),
                    );
                    if let Some(root) = verify_ctx.expected_trust_root {
                        map.insert(
                            String::from("pinned_governance_trust_root_digest"),
                            JsonValue::String(root.keyset_digest().to_hex()),
                        );
                    }
                    map.insert(
                        String::from("rollback_checked"),
                        JsonValue::Bool(outcome.rollback_checked),
                    );
                    if let Some(hwm_seq) = outcome.high_water_sequence {
                        let hw_val = match json_non_negative_int(
                            hwm_seq,
                            "high_water_sequence",
                            output_format,
                            stdout,
                            stderr,
                        ) {
                            Ok(v) => v,
                            Err(code) => return code,
                        };
                        map.insert(String::from("high_water_sequence"), hw_val);
                        map.insert(
                            String::from("latest_beyond_high_water"),
                            JsonValue::Bool(outcome.latest_beyond_high_water),
                        );
                    }
                    map.insert(
                        String::from("principal"),
                        JsonValue::String(bound.as_str().to_owned()),
                    );
                    map.insert(
                        String::from("tenant"),
                        JsonValue::String(outcome.tenant_id.as_str().to_owned()),
                    );
                    let count = match json_non_negative_int(
                        outcome.entry_count,
                        "entries",
                        output_format,
                        stdout,
                        stderr,
                    ) {
                        Ok(v) => v,
                        Err(code) => return code,
                    };
                    map.insert(String::from("entries"), count);
                    emit_json(stdout, stderr, &JsonValue::Object(map))
                }
            }
        }
        Err(TrustAnchorError::MissingHighWaterRecord) => emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::ValidationError,
            "missing_high_water_evidence",
            &format!(
                "high-water store contains no persisted rollback coordinate for tenant {}",
                tenant.as_str()
            ),
        ),
        Err(err) => {
            let wrapped = ApproverError::TrustAnchor(err);
            emit_approver_error(output_format, stdout, stderr, &wrapped)
        }
    }
}

pub(super) struct VerifiedLogOutcome {
    pub(super) tenant_id: TenantId,
    pub(super) log_present: bool,
    pub(super) entry_count: usize,
    pub(super) rollback_checked: bool,
    pub(super) high_water_sequence: Option<u64>,
    pub(super) latest_beyond_high_water: bool,
}

pub(super) fn format_verified_log_text_line(
    bound: &PrincipalId,
    outcome: &VerifiedLogOutcome,
    governance_separation_enforced: bool,
    verification_mode: &str,
    pinned_trust_root_digest: Option<&Sha512Digest>,
) -> String {
    let prefix = if outcome.rollback_checked {
        "verified"
    } else {
        "rollback_unchecked"
    };
    let mut line = format!(
        "{prefix} principal={} tenant={} entries={}",
        bound.as_str(),
        outcome.tenant_id.as_str(),
        outcome.entry_count,
    );
    if let Some(hwm_seq) = outcome.high_water_sequence {
        line.push_str(&format!(
            " high_water_sequence={hwm_seq} latest_beyond_high_water={}",
            outcome.latest_beyond_high_water
        ));
    }
    line.push_str(&format!(
        " governance_separation_enforced={governance_separation_enforced} authenticated=true verification_mode={verification_mode}"
    ));
    if let Some(digest) = pinned_trust_root_digest {
        line.push_str(" pinned_governance_trust_root_digest=");
        line.push_str(&digest.to_hex());
    }
    line
}

struct PreparedVerifiedAnchorInputs {
    trust_cfg: ParsedTrustConfig,
    effective_gov_keys: Vec<TrustedComponentKey>,
    ctx_checkpoint_policy: BoundCheckpointPolicy,
}

impl PreparedVerifiedAnchorInputs {
    fn build_policy<'a>(
        &'a self,
        bound_policy: &ApproverPrincipalConfig,
        verify_ctx: &AnchorVerificationContext<'a>,
    ) -> Result<AnchorCryptoPolicy<'a>, ApproverError> {
        let mut policy = AnchorCryptoPolicy::genesis(self.trust_cfg.profile, self.trust_cfg.suite)
            .with_expected_anchor_id(verify_ctx.expected_anchor_id())
            .with_governance_keys(&self.effective_gov_keys)
            .with_checkpoint_trust_policy(self.ctx_checkpoint_policy.checkpoint_trust_policy())
            .with_key_set_epoch_policy(self.ctx_checkpoint_policy.key_set_epoch_policy());
        if !bound_policy.governance_separation_enforced() {
            #[cfg(feature = "bootstrap-empty-governance")]
            {
                policy = policy.with_bootstrap_empty_governance_keys();
            }
            #[cfg(not(feature = "bootstrap-empty-governance"))]
            {
                return Err(ApproverError::BootstrapEmptyGovernanceDisabled(
                    "anchor directory uses bootstrap empty-governance posture, which requires the non-default bootstrap-empty-governance feature",
                ));
            }
        }
        policy.profile_epoch = self.trust_cfg.profile_epoch;
        policy.selection = verify_ctx.selection;
        policy.exception = verify_ctx.exception;
        policy.expected_trust_root = verify_ctx.expected_trust_root;
        policy.observed_assurance_label = self.trust_cfg.observed_assurance_label;
        Ok(policy)
    }
}

fn prepare_verified_anchor_inputs(
    bound_policy: &ApproverPrincipalConfig,
    cfg_path: &Path,
    verify_ctx: &AnchorVerificationContext<'_>,
) -> Result<PreparedVerifiedAnchorInputs, ApproverError> {
    if bound_policy.governance_separation_enforced() && verify_ctx.expected_trust_root.is_none() {
        return Err(ApproverError::InvalidVerificationContext(
            "authenticated verification requires expected_trust_root when governance separation is enforced",
        ));
    }
    let trust_cfg = load_trust_config(cfg_path)?;
    validate_trust_config_keys(&trust_cfg, bound_policy.governance_separation_enforced())?;
    bound_policy.verify_crypto_policy(trust_cfg.profile, trust_cfg.suite)?;
    bound_policy.verify_profile_epoch_and_assurance_label(
        trust_cfg.profile_epoch,
        trust_cfg.observed_assurance_label,
    )?;
    bound_policy.verify_epoch_trusted_keys(&trust_cfg.epoch_trusted_keys)?;
    let effective_gov_keys = trust_cfg.all_governance_keys();
    bound_policy.verify_governance_keys(&effective_gov_keys)?;
    bound_policy.verify_governance_trust_root(trust_cfg.governance_trust_root_binding.as_ref())?;
    bound_policy.verify_checkpoint_policy(trust_cfg.checkpoint_policy)?;
    let ctx_checkpoint_policy = BoundCheckpointPolicy::from_policies(
        verify_ctx.checkpoint_trust_policy,
        verify_ctx.key_set_epoch_policy,
    )?;
    bound_policy.verify_checkpoint_policy(ctx_checkpoint_policy)?;
    bound_policy.verify_crypto_policy(verify_ctx.expected_profile, verify_ctx.expected_suite)?;
    bound_policy.verify_profile_epoch_and_assurance_label(
        verify_ctx.expected_profile_epoch,
        verify_ctx.expected_observed_assurance_label,
    )?;
    if verify_ctx.expected_epoch_anchor_keys != *bound_policy.bound_epoch_anchor_keys() {
        return Err(ApproverError::TrustConfigKeyMismatch);
    }
    if let (Some(cfg_root), Some(ctx_root)) = (
        trust_cfg.governance_trust_root_binding,
        verify_ctx.expected_trust_root,
    ) && cfg_root != *ctx_root
    {
        return Err(ApproverError::InvalidTrustConfig(
            "trust config governance_trust_root disagrees with verification context",
        ));
    }
    bound_policy.verify_governance_trust_root(verify_ctx.expected_trust_root)?;
    Ok(PreparedVerifiedAnchorInputs {
        trust_cfg,
        effective_gov_keys,
        ctx_checkpoint_policy,
    })
}

pub(super) fn handle_anchor_reconcile_pending_highwater<Out: Write, ErrOut: Write>(
    args: &[OsString],
    verify_ctx: AnchorVerificationContext<'_>,
    usage: &str,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> MunioExitCode {
    if is_standalone_help(args) {
        return write_usage(usage, stdout, stderr);
    }
    let error_format = requested_output_format(args);
    let mut anchor_dir: Option<PathBuf> = None;
    let mut tenant_raw: Option<String> = None;
    let mut high_water_dir: Option<PathBuf> = None;
    let mut trust_config_path: Option<PathBuf> = None;
    let mut trusted_sequence: Option<u64> = None;
    let mut trusted_digest: Option<Sha512Digest> = None;
    let mut abandon_reset: Option<bool> = None;
    let mut authorization_ref: Option<String> = None;
    let mut operator_principal_raw: Option<String> = None;
    let mut max_log_bytes: Option<u64> = None;
    let mut format: Option<OutputFormat> = None;
    let mut iter = args.iter();

    while let Some(raw_arg) = iter.next() {
        let (arg_cow, inline) = match split_flag_arg(raw_arg, error_format, stdout, stderr) {
            Ok(parts) => parts,
            Err(code) => return code,
        };
        let arg = arg_cow.as_ref();
        match arg {
            "--help" | "-h" => {
                if let Err(code) =
                    reject_inline_flag_value(inline, arg, error_format, stdout, stderr)
                {
                    return code;
                }
                return emit_cli_error(
                    error_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    "help flag must be passed alone without additional arguments",
                );
            }
            "--anchor-dir" => {
                if let Err(code) =
                    ensure_flag_unset(&anchor_dir, "--anchor-dir", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_path(
                    inline,
                    &mut iter,
                    "--anchor-dir",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                anchor_dir = Some(val);
            }
            "--tenant" => {
                if let Err(code) =
                    ensure_flag_unset(&tenant_raw, "--tenant", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--tenant",
                    "--tenant value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                tenant_raw = Some(val);
            }
            "--high-water" => {
                if let Err(code) = ensure_flag_unset(
                    &high_water_dir,
                    "--high-water",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                let val = match take_flag_path(
                    inline,
                    &mut iter,
                    "--high-water",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                high_water_dir = Some(val);
            }
            "--trust-config" => {
                if let Err(code) = ensure_flag_unset(
                    &trust_config_path,
                    "--trust-config",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                let val = match take_flag_path(
                    inline,
                    &mut iter,
                    "--trust-config",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                trust_config_path = Some(val);
            }
            "--trusted-sequence" => {
                if let Err(code) = ensure_flag_unset(
                    &trusted_sequence,
                    "--trusted-sequence",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                let raw = match take_flag_str(
                    inline,
                    &mut iter,
                    "--trusted-sequence",
                    "--trusted-sequence value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                let parsed = match parse_positive_sequence(
                    &raw,
                    "--trusted-sequence",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                trusted_sequence = Some(parsed);
            }
            "--trusted-digest" => {
                if let Err(code) = ensure_flag_unset(
                    &trusted_digest,
                    "--trusted-digest",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                let raw = match take_flag_str(
                    inline,
                    &mut iter,
                    "--trusted-digest",
                    "--trusted-digest value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                let parsed = match Sha512Digest::from_hex(&raw) {
                    Ok(d) => d,
                    Err(_) => {
                        let escaped = format_escaped_bounded(&raw, MAX_DISPLAY_BYTES);
                        return emit_cli_error(
                            error_format,
                            stdout,
                            stderr,
                            MunioExitCode::UsageError,
                            "usage_error",
                            &format!(
                                "invalid --trusted-digest value {escaped} (expected 128-character lowercase SHA-512 hex)"
                            ),
                        );
                    }
                };
                trusted_digest = Some(parsed);
            }
            "--abandon-uncommitted-manual-reset" => {
                if let Err(code) = reject_inline_flag_value(
                    inline,
                    "--abandon-uncommitted-manual-reset",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                if let Err(code) = ensure_flag_unset(
                    &abandon_reset,
                    "--abandon-uncommitted-manual-reset",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                abandon_reset = Some(true);
            }
            "--authorization-ref" => {
                if let Err(code) = ensure_flag_unset(
                    &authorization_ref,
                    "--authorization-ref",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--authorization-ref",
                    "--authorization-ref value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                authorization_ref = Some(val);
            }
            "--operator-principal" => {
                if let Err(code) = ensure_flag_unset(
                    &operator_principal_raw,
                    "--operator-principal",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--operator-principal",
                    "--operator-principal value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                operator_principal_raw = Some(val);
            }
            "--max-log-bytes" => {
                if let Err(code) = ensure_flag_unset(
                    &max_log_bytes,
                    "--max-log-bytes",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                let raw = match take_flag_str(
                    inline,
                    &mut iter,
                    "--max-log-bytes",
                    "--max-log-bytes value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                let parsed = match parse_max_log_bytes(&raw, error_format, stdout, stderr) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                max_log_bytes = Some(parsed);
            }
            "-o" | "--output" => {
                if let Err(code) =
                    ensure_flag_unset(&format, "--output", error_format, stdout, stderr)
                {
                    return code;
                }
                let val = match take_flag_str(
                    inline,
                    &mut iter,
                    "--output",
                    "--output value",
                    error_format,
                    stdout,
                    stderr,
                ) {
                    Ok(v) => v,
                    Err(code) => return code,
                };
                match parse_output_format(&val) {
                    Ok(fmt) => format = Some(fmt),
                    Err(msg) => {
                        return emit_cli_error(
                            error_format,
                            stdout,
                            stderr,
                            MunioExitCode::UsageError,
                            "usage_error",
                            &msg,
                        );
                    }
                }
            }
            flag => {
                let escaped = format_escaped_bounded(flag, MAX_DISPLAY_BYTES);
                return emit_cli_error(
                    error_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    &format!("unexpected argument {escaped}"),
                );
            }
        }
    }

    let output_format = format.unwrap_or(OutputFormat::Text);
    let Some(dir) = anchor_dir else {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "missing required flag --anchor-dir",
        );
    };
    let Some(raw_t) = tenant_raw else {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "missing required flag --tenant",
        );
    };
    let Some(hw_path) = high_water_dir else {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "missing required flag --high-water",
        );
    };
    let Some(cfg_path) = trust_config_path else {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "missing required flag --trust-config",
        );
    };
    enum ReconcileEvidenceArg {
        TrustedFloor(TenantHighWater),
        ManualReset {
            authorization_ref: String,
            operator_principal: PrincipalId,
        },
    }

    let has_floor_flags = trusted_sequence.is_some() || trusted_digest.is_some();
    let has_reset_flags =
        abandon_reset.is_some() || authorization_ref.is_some() || operator_principal_raw.is_some();
    if has_floor_flags && has_reset_flags {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "cannot combine --trusted-sequence/--trusted-digest with --abandon-uncommitted-manual-reset/--authorization-ref/--operator-principal",
        );
    }
    let evidence_arg = if has_floor_flags {
        let (Some(sequence), Some(checkpoint_digest)) = (trusted_sequence, trusted_digest) else {
            return emit_cli_error(
                output_format,
                stdout,
                stderr,
                MunioExitCode::UsageError,
                "usage_error",
                "both --trusted-sequence and --trusted-digest are required together",
            );
        };
        ReconcileEvidenceArg::TrustedFloor(TenantHighWater {
            sequence,
            checkpoint_digest,
        })
    } else if has_reset_flags {
        if abandon_reset != Some(true) {
            return emit_cli_error(
                output_format,
                stdout,
                stderr,
                MunioExitCode::UsageError,
                "usage_error",
                "--authorization-ref and --operator-principal require --abandon-uncommitted-manual-reset",
            );
        }
        let Some(auth_ref) = authorization_ref else {
            return emit_cli_error(
                output_format,
                stdout,
                stderr,
                MunioExitCode::UsageError,
                "usage_error",
                "--abandon-uncommitted-manual-reset requires --authorization-ref",
            );
        };
        if auth_ref.len() > munio_trust_anchor::MAX_AUTHORIZATION_REF_BYTES
            || !auth_ref.bytes().all(|b| b.is_ascii_graphic())
        {
            return emit_cli_error(
                output_format,
                stdout,
                stderr,
                MunioExitCode::UsageError,
                "usage_error",
                "invalid --authorization-ref (expected 1..=128 printable non-whitespace ASCII bytes)",
            );
        }
        let Some(op_raw) = operator_principal_raw else {
            return emit_cli_error(
                output_format,
                stdout,
                stderr,
                MunioExitCode::UsageError,
                "usage_error",
                "--abandon-uncommitted-manual-reset requires --operator-principal",
            );
        };
        let operator_principal = match PrincipalId::parse(&op_raw) {
            Ok(id) => id,
            Err(err) => {
                return emit_cli_error(
                    output_format,
                    stdout,
                    stderr,
                    MunioExitCode::UsageError,
                    "usage_error",
                    &format!("invalid --operator-principal: {err}"),
                );
            }
        };
        ReconcileEvidenceArg::ManualReset {
            authorization_ref: auth_ref,
            operator_principal,
        }
    } else {
        return emit_cli_error(
            output_format,
            stdout,
            stderr,
            MunioExitCode::UsageError,
            "usage_error",
            "either --trusted-sequence/--trusted-digest or --abandon-uncommitted-manual-reset/--authorization-ref/--operator-principal is required",
        );
    };

    let tenant = match parse_non_nil_tenant_flag(&raw_t) {
        Ok(t) => t,
        Err(msg) => {
            return emit_cli_error(
                output_format,
                stdout,
                stderr,
                MunioExitCode::UsageError,
                "invalid_tenant",
                &msg,
            );
        }
    };
    let lock = match lock_anchor_dir_exclusive_for_approver(&dir) {
        Ok(lock) => lock,
        Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
    };
    let bound_policy = match read_bound_principal_policy_unlocked(lock.root_dir()) {
        Ok(policy) => policy,
        Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
    };
    let prepared = match prepare_verified_anchor_inputs(&bound_policy, &cfg_path, &verify_ctx) {
        Ok(prepared) => prepared,
        Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
    };
    if matches!(evidence_arg, ReconcileEvidenceArg::ManualReset { .. })
        && verify_ctx.reset_audit_sink.is_none()
    {
        return emit_approver_error(
            output_format,
            stdout,
            stderr,
            &ApproverError::InvalidVerificationContext(
                "manual trust reset requires an independently protected reset_audit_sink in AnchorVerificationContext",
            ),
        );
    }
    let hwm_store_res = match &verify_ctx.reset_audit_sink {
        Some(sink) => FileTenantHighWaterStore::open_existing_with_reset_audit_sink(
            &hw_path,
            Arc::clone(sink),
        ),
        None => FileTenantHighWaterStore::open_existing(&hw_path),
    };
    let hwm_store = match hwm_store_res {
        Ok(store) => store,
        Err(err) => {
            let wrapped = ApproverError::TrustAnchor(err);
            return emit_approver_error(output_format, stdout, stderr, &wrapped);
        }
    };
    let policy = match prepared.build_policy(&bound_policy, &verify_ctx) {
        Ok(policy) => policy,
        Err(err) => return emit_approver_error(output_format, stdout, stderr, &err),
    };
    let effective_max_log_bytes = max_log_bytes.unwrap_or(DEFAULT_MAX_LOG_BYTES);
    let evidence = match evidence_arg {
        ReconcileEvidenceArg::TrustedFloor(hwm) => {
            if output_format == OutputFormat::Json {
                if let Err(code) = json_non_negative_int(
                    hwm.sequence,
                    "trusted_sequence",
                    output_format,
                    stdout,
                    stderr,
                ) {
                    return code;
                }
                match inspect_tenant_log_under_lock(&lock, &tenant, effective_max_log_bytes) {
                    Ok(summary) => {
                        if let Some(latest) = &summary.latest
                            && let Err(code) = json_non_negative_int(
                                latest.record.sequence,
                                "high_water_sequence",
                                output_format,
                                stdout,
                                stderr,
                            )
                        {
                            return code;
                        }
                    }
                    Err(err) => {
                        let wrapped = ApproverError::TrustAnchor(err);
                        return emit_approver_error(output_format, stdout, stderr, &wrapped);
                    }
                }
            }
            PendingHighWaterEvidence::TrustedFloor(hwm)
        }
        ReconcileEvidenceArg::ManualReset {
            authorization_ref,
            operator_principal,
        } => PendingHighWaterEvidence::AuditedManualTrustReset {
            authorization_ref,
            authority_principal: Some(bound_policy.authority_principal().clone()),
            operator_principal: Some(operator_principal),
        },
    };
    match reconcile_pending_high_water_under_lock(
        &lock,
        &tenant,
        &policy,
        &prepared.trust_cfg.epoch_trusted_keys,
        verify_ctx.verifier,
        effective_max_log_bytes,
        &hwm_store,
        evidence,
    ) {
        Ok(outcome) => {
            let bound = bound_policy.authority_principal();
            let action_str = match outcome.action {
                PendingHighWaterReconciliationAction::CompletedFromAuthenticatedLog => {
                    "completed_from_authenticated_log"
                }
                PendingHighWaterReconciliationAction::AbandonedByAuditedManualTrustReset => {
                    "abandoned_by_audited_manual_reset"
                }
            };
            let mut committed_summary = format!(
                "reconciled=true tenant={} action={action_str}",
                outcome.tenant_id.as_str()
            );
            if let Some(hwm) = outcome.high_water {
                committed_summary.push_str(&format!(" high_water_sequence={}", hwm.sequence));
            }
            if let Some(auth_ref) = &outcome.authorization_ref {
                committed_summary.push_str(" authorization_ref=");
                committed_summary.push_str(auth_ref);
            }
            if let Some(seq) = outcome.reset_audit_sequence {
                committed_summary.push_str(&format!(" reset_audit_sequence={seq}"));
            }
            match output_format {
                OutputFormat::Text => {
                    let mut line = format!(
                        "reconciled principal={} tenant={} action={action_str}",
                        bound.as_str(),
                        outcome.tenant_id.as_str()
                    );
                    if let Some(hwm) = outcome.high_water {
                        line.push_str(&format!(
                            " high_water_sequence={} checkpoint_digest={}",
                            hwm.sequence,
                            hwm.checkpoint_digest.to_hex()
                        ));
                    }
                    if let Some(auth_ref) = &outcome.authorization_ref {
                        line.push_str(" authorization_ref=");
                        line.push_str(auth_ref);
                    }
                    if let Some(recorded_at) = outcome.reset_audit_recorded_at_unix_secs {
                        line.push_str(&format!(" reset_audit_recorded_at_unix_secs={recorded_at}"));
                    }
                    if let Some(seq) = outcome.reset_audit_sequence {
                        line.push_str(&format!(" reset_audit_sequence={seq}"));
                    }
                    if let Some(digest) = outcome.reset_audit_record_sha512 {
                        line.push_str(" reset_audit_record_sha512=");
                        line.push_str(&digest.to_hex());
                    }
                    write_committed_stdout_line(stdout, stderr, &line, &committed_summary)
                }
                OutputFormat::Json => {
                    let mut map = BTreeMap::new();
                    map.insert(String::from("reconciled"), JsonValue::Bool(true));
                    map.insert(
                        String::from("principal"),
                        JsonValue::String(bound.as_str().to_owned()),
                    );
                    map.insert(
                        String::from("tenant"),
                        JsonValue::String(outcome.tenant_id.as_str().to_owned()),
                    );
                    map.insert(
                        String::from("action"),
                        JsonValue::String(String::from(action_str)),
                    );
                    if let Some(hwm) = outcome.high_water {
                        let hw_val = match committed_json_non_negative_int(
                            hwm.sequence,
                            "high_water_sequence",
                            stdout,
                            stderr,
                            &committed_summary,
                        ) {
                            Ok(v) => v,
                            Err(code) => return code,
                        };
                        map.insert(String::from("high_water_sequence"), hw_val);
                        map.insert(
                            String::from("checkpoint_digest"),
                            JsonValue::String(hwm.checkpoint_digest.to_hex()),
                        );
                    }
                    if let Some(auth_ref) = outcome.authorization_ref {
                        map.insert(
                            String::from("authorization_ref"),
                            JsonValue::String(auth_ref),
                        );
                    }
                    if let Some(recorded_at) = outcome.reset_audit_recorded_at_unix_secs {
                        let ts_val = match committed_json_non_negative_int(
                            recorded_at,
                            "reset_audit_recorded_at_unix_secs",
                            stdout,
                            stderr,
                            &committed_summary,
                        ) {
                            Ok(v) => v,
                            Err(code) => return code,
                        };
                        map.insert(String::from("reset_audit_recorded_at_unix_secs"), ts_val);
                    }
                    if let Some(seq) = outcome.reset_audit_sequence {
                        let seq_val = match committed_json_non_negative_int(
                            seq,
                            "reset_audit_sequence",
                            stdout,
                            stderr,
                            &committed_summary,
                        ) {
                            Ok(v) => v,
                            Err(code) => return code,
                        };
                        map.insert(String::from("reset_audit_sequence"), seq_val);
                    }
                    if let Some(digest) = outcome.reset_audit_record_sha512 {
                        map.insert(
                            String::from("reset_audit_record_sha512"),
                            JsonValue::String(digest.to_hex()),
                        );
                    }
                    emit_committed_json(stdout, stderr, &JsonValue::Object(map), &committed_summary)
                }
            }
        }
        Err(err) => {
            let wrapped = ApproverError::TrustAnchor(err);
            emit_approver_error(output_format, stdout, stderr, &wrapped)
        }
    }
}

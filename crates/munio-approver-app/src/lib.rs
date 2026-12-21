//! Isolated approver and independent freshness-anchor authority host for Munio.
//!
//! This crate is intentionally firewalled from management-plane crates (`munio-cli`, `munio-app`
//! (planned), `munio-api` (planned), `munio-store-local`, `munio-store-pg` (planned),
//! `munio-authz`, `munio-bundle`) so the independent freshness-anchor authority operates
//! under a strictly separated principal and storage directory outside backup-rollback domains.
//!
//! The persisted `.munio-approver-principal` policy file enforces application-level principal
//! separation and complements — rather than replaces — OS/host-level process, account, and
//! filesystem isolation.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fmt;
use std::io::{self, Write};

use munio_contracts::ids::{MunioExitCode, PrincipalId, format_escaped_bounded};
use munio_crypto::registry::{
    AssuranceLabel, CryptoProfile, GovernanceTrustRootBinding, SignatureSuite,
};
use munio_crypto::roles::SignatureVerifier;
use munio_trust_anchor::{
    AnchorId, CheckpointTrustPolicy, EpochTrustedKeys, KeySetEpochPolicy, TrustAnchorError,
};

mod args;
mod commands;
mod output;
mod principal;

use args::{os_arg_to_str, requested_output_format};
use commands::{handle_anchor, handle_version};
use output::{emit_approver_error, emit_cli_error, usage_text, write_usage};
use principal::MAX_DISPLAY_BYTES;
pub use principal::{
    APPROVER_PRINCIPAL_FILE, AnchorVerificationContext, ApproverAnchorHost,
    ApproverPrincipalConfig, BoundAnchorKey, BoundCheckpointPolicy, BoundGovernanceKey,
    BoundGovernanceTrustRoot, bind_anchor_principal, read_bound_principal,
    read_bound_principal_policy,
};

/// Output encoding supported by `munio-approve` subcommands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// Human-readable single-line or key-value text output.
    Text,
    /// Canonical MCJ-1 JSON output.
    Json,
}

/// Errors returned by the isolated approver host and principal binding checks.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApproverError {
    /// Principal identifier failed canonical syntax validation.
    InvalidPrincipal(String),
    /// Authority principal overlaps with an excluded management-plane or repository principal.
    PrincipalOverlap {
        /// Conflicting principal identifier.
        principal: PrincipalId,
    },
    /// Existing anchor directory is already bound to a different authority principal.
    PrincipalMismatch {
        /// Principal already bound on disk.
        bound: PrincipalId,
        /// Conflicting principal requested by caller.
        requested: PrincipalId,
    },
    /// Existing anchor directory is bound with a different set of excluded principals.
    PrincipalExclusionMismatch {
        /// Excluded principals persisted on disk.
        bound_excluded: BTreeSet<PrincipalId>,
        /// Conflicting excluded principals requested by caller.
        requested_excluded: BTreeSet<PrincipalId>,
    },
    /// Excluded principal set was empty without explicit opt-in.
    EmptyExcludedPrincipals,
    /// Existing anchor directory is bound with a different `allow_empty_excluded_principals`
    /// posture.
    AllowEmptyExcludedMismatch {
        /// Posture persisted on disk.
        bound: bool,
        /// Conflicting posture requested by caller.
        requested: bool,
    },
    /// Existing anchor directory is bound with a different `governance_separation_enforced`
    /// posture.
    GovernanceSeparationMismatch {
        /// Posture persisted on disk.
        bound: bool,
        /// Conflicting posture requested by caller.
        requested: bool,
    },
    /// Existing anchor directory is bound with different per-epoch trusted anchor keys.
    BoundEpochAnchorKeysMismatch {
        /// Number of epochs bound on disk.
        bound_epoch_count: usize,
        /// Number of epochs requested by caller.
        requested_epoch_count: usize,
    },
    /// Existing anchor directory is bound with a different cryptographic profile epoch.
    BoundProfileEpochMismatch {
        /// Profile epoch bound on disk.
        bound: u64,
        /// Conflicting profile epoch requested by caller.
        requested: u64,
    },
    /// Existing anchor directory is bound with a different observed assurance label.
    BoundAssuranceLabelMismatch {
        /// Observed assurance label bound on disk.
        bound: Option<AssuranceLabel>,
        /// Conflicting observed assurance label requested by caller.
        requested: Option<AssuranceLabel>,
    },
    /// Anchor directory has no bound anchor keys recorded in its principal policy.
    UnboundAnchorKeys,
    /// Anchor directory has no bound governance keys recorded while governance separation is
    /// enforced.
    UnboundGovernanceKeys,
    /// Anchor directory has no bound governance trust root recorded while governance separation
    /// is enforced.
    UnboundGovernanceTrustRoot,
    /// Bootstrap empty-governance-keys mode was requested or encountered on disk in a build
    /// compiled without the opt-in `bootstrap-empty-governance` feature.
    BootstrapEmptyGovernanceDisabled(&'static str),
    /// Existing anchor directory is bound with a different set of governance keys.
    BoundGovernanceKeysMismatch {
        /// Number of governance keys bound on disk.
        bound_count: usize,
        /// Number of governance keys requested by caller.
        requested_count: usize,
    },
    /// Existing anchor directory is bound with a different governance trust root.
    BoundGovernanceTrustRootMismatch,
    /// Anchor directory has no bound cryptographic profile and signature suite recorded in its
    /// principal policy.
    UnboundCryptoPolicy,
    /// Existing anchor directory is bound with a different cryptographic profile or signature
    /// suite.
    BoundCryptoPolicyMismatch {
        /// Cryptographic profile bound on disk.
        bound_profile: CryptoProfile,
        /// Signature suite bound on disk.
        bound_suite: SignatureSuite,
        /// Cryptographic profile requested by caller.
        requested_profile: CryptoProfile,
        /// Signature suite requested by caller.
        requested_suite: SignatureSuite,
    },
    /// Supplied trust configuration's `epoch_trusted_keys` do not match the per-epoch anchor keys
    /// bound to the directory's authority principal.
    TrustConfigKeyMismatch,
    /// Supplied governance keys do not match the governance keys bound to the directory's
    /// authority principal.
    TrustConfigGovernanceKeyMismatch,
    /// Supplied governance trust root does not match the governance trust root bound to the
    /// directory's authority principal.
    TrustConfigGovernanceTrustRootMismatch,
    /// Supplied trust configuration contains an anchor component key that overlaps with a
    /// governance key (by key identifier or public-key bytes).
    GovernanceKeyOverlap,
    /// Supplied trust configuration or host authority cryptographic profile/suite does not match
    /// the policy bound to the directory's authority principal.
    TrustConfigPolicyMismatch {
        /// Cryptographic profile bound on disk.
        bound_profile: CryptoProfile,
        /// Signature suite bound on disk.
        bound_suite: SignatureSuite,
        /// Cryptographic profile supplied by caller or trust configuration.
        supplied_profile: CryptoProfile,
        /// Signature suite supplied by caller or trust configuration.
        supplied_suite: SignatureSuite,
    },
    /// Anchor directory has no bound checkpoint trust-coordinate and key-set epoch policy
    /// recorded in its principal policy.
    UnboundCheckpointPolicy,
    /// Existing anchor directory is bound with a different checkpoint trust-coordinate or
    /// key-set epoch policy.
    BoundCheckpointPolicyMismatch {
        /// Checkpoint policy bound on disk.
        bound: BoundCheckpointPolicy,
        /// Conflicting checkpoint policy requested by caller.
        requested: BoundCheckpointPolicy,
    },
    /// Supplied trust configuration, tail authenticator, or verification context checkpoint
    /// policy does not match the checkpoint policy bound to the directory's authority principal.
    TrustConfigCheckpointPolicyMismatch {
        /// Checkpoint policy bound on disk.
        bound: BoundCheckpointPolicy,
        /// Checkpoint policy supplied by caller or trust configuration.
        supplied: BoundCheckpointPolicy,
    },
    /// Supplied trust configuration, host authority, or verification context profile epoch does
    /// not match the profile epoch bound to the directory's authority principal.
    TrustConfigProfileEpochMismatch {
        /// Profile epoch bound on disk or pinned out-of-band.
        bound: u64,
        /// Conflicting profile epoch supplied by caller or trust configuration.
        supplied: u64,
    },
    /// Supplied trust configuration, host authority, or verification context observed assurance
    /// label does not match the label bound to the directory's authority principal.
    TrustConfigAssuranceLabelMismatch {
        /// Observed assurance label bound on disk or pinned out-of-band.
        bound: Option<AssuranceLabel>,
        /// Conflicting observed assurance label supplied by caller or trust configuration.
        supplied: Option<AssuranceLabel>,
    },
    /// Out-of-band [`AnchorVerificationContext`] configuration is incomplete, duplicated, or
    /// inconsistent.
    InvalidVerificationContext(&'static str),
    /// Checkpoint trust-coordinate or key-set epoch verification policy is unpinned, inverted,
    /// zero, or unbounded.
    InvalidCheckpointPolicy(&'static str),
    /// Anchor directory does not exist or has not been initialized yet.
    AnchorNotFound(&'static str),
    /// Trust configuration file is missing, symlinked, oversized, world-writable, or
    /// syntactically invalid.
    InvalidTrustConfig(&'static str),
    /// Principal binding file is missing, symlinked, oversized, world-writable, or syntactically
    /// invalid.
    CorruptPrincipalBinding(&'static str),
    /// Principal binding installation reached the durable link step, but a subsequent
    /// directory sync, temporary alias cleanup, or post-install verification step failed so the
    /// binding may already be committed on disk.
    OutcomeUncertain(String),
    /// Underlying freshness-anchor authority operation failed.
    TrustAnchor(TrustAnchorError),
    /// Filesystem I/O operation failed.
    Io(String),
}

impl fmt::Display for ApproverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPrincipal(msg) => write!(f, "invalid approver principal: {msg}"),
            Self::PrincipalOverlap { principal } => write!(
                f,
                "anchor authority principal `{}` must be distinct from management and repository principals",
                principal.as_str()
            ),
            Self::PrincipalMismatch { bound, requested } => write!(
                f,
                "anchor directory is bound to principal `{}`, refusing rebind to `{}`",
                bound.as_str(),
                requested.as_str()
            ),
            Self::PrincipalExclusionMismatch {
                bound_excluded,
                requested_excluded,
            } => write!(
                f,
                "anchor directory excluded principals mismatch (bound {} principal(s), requested {} principal(s))",
                bound_excluded.len(),
                requested_excluded.len()
            ),
            Self::EmptyExcludedPrincipals => f.write_str(
                "excluded principals must not be empty unless explicitly opted in",
            ),
            Self::AllowEmptyExcludedMismatch { bound, requested } => write!(
                f,
                "anchor directory allow_empty_excluded_principals posture mismatch (bound {bound}, requested {requested})"
            ),
            Self::GovernanceSeparationMismatch { bound, requested } => write!(
                f,
                "anchor directory governance_separation_enforced posture mismatch (bound {bound}, requested {requested})"
            ),
            Self::BoundEpochAnchorKeysMismatch {
                bound_epoch_count,
                requested_epoch_count,
            } => write!(
                f,
                "anchor directory bound per-epoch anchor keys mismatch (bound {bound_epoch_count} epoch(s), requested {requested_epoch_count} epoch(s))"
            ),
            Self::BoundProfileEpochMismatch { bound, requested } => write!(
                f,
                "anchor directory bound profile_epoch mismatch (bound {bound}, requested {requested})"
            ),
            Self::BoundAssuranceLabelMismatch { bound, requested } => write!(
                f,
                "anchor directory bound observed_assurance_label mismatch (bound {}, requested {})",
                bound.map_or("none", AssuranceLabel::as_str),
                requested.map_or("none", AssuranceLabel::as_str),
            ),
            Self::UnboundAnchorKeys => f.write_str(
                "anchor principal binding has no bound anchor keys; initialize with --trust-config to bind trusted keys",
            ),
            Self::UnboundGovernanceKeys => f.write_str(
                "anchor principal binding has no bound governance keys while governance separation is enforced",
            ),
            Self::UnboundGovernanceTrustRoot => f.write_str(
                "anchor principal binding has no bound governance trust root while governance separation is enforced",
            ),
            Self::BootstrapEmptyGovernanceDisabled(msg) => {
                write!(f, "bootstrap empty governance mode disabled: {msg}")
            }
            Self::BoundGovernanceKeysMismatch {
                bound_count,
                requested_count,
            } => write!(
                f,
                "anchor directory bound governance keys mismatch (bound {bound_count} key(s), requested {requested_count} key(s))"
            ),
            Self::BoundGovernanceTrustRootMismatch => f.write_str(
                "anchor directory bound governance trust root mismatch",
            ),
            Self::UnboundCryptoPolicy => f.write_str(
                "anchor principal binding has no bound cryptographic profile and suite; initialize with --trust-config to bind cryptographic policy",
            ),
            Self::BoundCryptoPolicyMismatch {
                bound_profile,
                bound_suite,
                requested_profile,
                requested_suite,
            } => write!(
                f,
                "anchor directory cryptographic policy mismatch (bound {}/{}, requested {}/{})",
                bound_profile.as_str(),
                bound_suite.as_str(),
                requested_profile.as_str(),
                requested_suite.as_str(),
            ),
            Self::TrustConfigKeyMismatch => f.write_str(
                "trust config epoch_trusted_keys do not match keys bound to anchor principal",
            ),
            Self::TrustConfigGovernanceKeyMismatch => f.write_str(
                "trust config governance keys do not match governance keys bound to anchor principal",
            ),
            Self::TrustConfigGovernanceTrustRootMismatch => f.write_str(
                "trust config governance_trust_root does not match governance trust root bound to anchor principal",
            ),
            Self::GovernanceKeyOverlap => {
                f.write_str("trust config anchor key overlaps with governance key")
            }
            Self::TrustConfigPolicyMismatch {
                bound_profile,
                bound_suite,
                supplied_profile,
                supplied_suite,
            } => write!(
                f,
                "trust config cryptographic policy {}/{} does not match bound anchor policy {}/{}",
                supplied_profile.as_str(),
                supplied_suite.as_str(),
                bound_profile.as_str(),
                bound_suite.as_str(),
            ),
            Self::UnboundCheckpointPolicy => f.write_str(
                "anchor principal binding has no bound checkpoint trust and key-set epoch policy; initialize with --trust-config to bind checkpoint policy",
            ),
            Self::BoundCheckpointPolicyMismatch { bound, requested } => write!(
                f,
                "anchor directory checkpoint policy mismatch (bound trust_root={} role={} epochs={}..={}, requested trust_root={} role={} epochs={}..={})",
                bound.trust_root_id,
                bound.role_id,
                bound.key_set_epoch_min,
                bound.key_set_epoch_max,
                requested.trust_root_id,
                requested.role_id,
                requested.key_set_epoch_min,
                requested.key_set_epoch_max,
            ),
            Self::TrustConfigCheckpointPolicyMismatch { bound, supplied } => write!(
                f,
                "checkpoint policy (trust_root={} role={} epochs={}..={}) does not match bound anchor checkpoint policy (trust_root={} role={} epochs={}..={})",
                supplied.trust_root_id,
                supplied.role_id,
                supplied.key_set_epoch_min,
                supplied.key_set_epoch_max,
                bound.trust_root_id,
                bound.role_id,
                bound.key_set_epoch_min,
                bound.key_set_epoch_max,
            ),
            Self::TrustConfigProfileEpochMismatch { bound, supplied } => write!(
                f,
                "profile_epoch {supplied} does not match bound anchor profile_epoch {bound}"
            ),
            Self::TrustConfigAssuranceLabelMismatch { bound, supplied } => write!(
                f,
                "observed_assurance_label {} does not match bound anchor observed_assurance_label {}",
                supplied.map_or("none", AssuranceLabel::as_str),
                bound.map_or("none", AssuranceLabel::as_str),
            ),
            Self::InvalidVerificationContext(msg) => {
                write!(f, "invalid anchor verification context: {msg}")
            }
            Self::InvalidCheckpointPolicy(msg) => {
                write!(f, "invalid checkpoint verification policy: {msg}")
            }
            Self::AnchorNotFound(msg) => {
                write!(f, "anchor directory not found: {msg}")
            }
            Self::InvalidTrustConfig(msg) => {
                write!(f, "invalid trust config: {msg}")
            }
            Self::CorruptPrincipalBinding(msg) => {
                write!(f, "corrupt approver principal binding: {msg}")
            }
            Self::OutcomeUncertain(msg) => write!(f, "approver outcome uncertain: {msg}"),
            Self::TrustAnchor(err) => write!(f, "trust anchor error: {err}"),
            Self::Io(msg) => write!(f, "approver I/O error: {msg}"),
        }
    }
}

impl std::error::Error for ApproverError {}

impl From<TrustAnchorError> for ApproverError {
    fn from(value: TrustAnchorError) -> Self {
        Self::TrustAnchor(value)
    }
}

/// Execute the standalone `munio-approve` CLI using OS-native process arguments and standard
/// streams.
///
/// The standalone surface exposes `help`, `version`, `anchor init`, `anchor status`, and
/// `anchor inspect-log`. Authenticated `anchor verify-log` is exposed exclusively when a caller
/// supplies an explicit [`AnchorVerificationContext`] via [`run_os_with_verifier`] or
/// [`run_os_with_context`].
#[must_use]
pub fn run() -> MunioExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run_os_with_context(&args, None, &mut stdout, &mut stderr)
}

/// Execute the `munio-approve` CLI with OS-native arguments, a cryptographic
/// [`SignatureVerifier`] backend, and explicit pinned checkpoint trust-coordinate and bounded
/// key-set epoch policies for `anchor verify-log`.
///
/// Fails closed with [`MunioExitCode::PolicyRefused`] if `checkpoint_trust_policy` is unpinned
/// (`ConsistentChainOnly`) or `key_set_epoch_policy` is inverted or unbounded.
///
/// Path arguments (`--anchor-dir`, `--trust-config`, `--high-water`) preserve OS-native non-UTF-8
/// paths in both separate (`--flag <path>`) and inline (`--flag=<path>`) forms on Unix and
/// Windows; on other platforms without raw byte or UTF-16 `OsStr` splitting, pass non-UTF-8 paths
/// as separate arguments (`--flag <path>`). Non-UTF-8 flags or identifiers fail closed with
/// [`MunioExitCode::UsageError`] without panicking.
///
/// # JSON error output contract
///
/// Whenever `-o json` or `--output json` is requested, every non-zero exit (usage, parsing,
/// validation, principal-binding, conflict, or policy refusal) emits a single canonical MCJ-1
/// JSON object to `stdout` with exact fields `{"exit_code":<u8>,"message":<string>,"reason":<string>,"status":"error"}`.
/// In default text mode, errors are written to `stderr` as `error: <message>`.
#[must_use]
#[expect(
    clippy::too_many_arguments,
    reason = "CLI entry point pins verifier, anchor identity, crypto policy, per-epoch trusted keys, checkpoint policy, and IO streams explicitly"
)]
pub fn run_os_with_verifier<Out: Write, ErrOut: Write>(
    args: &[OsString],
    verifier: &dyn SignatureVerifier,
    expected_anchor_id: AnchorId,
    expected_profile: CryptoProfile,
    expected_suite: SignatureSuite,
    expected_epoch_trusted_keys: &[EpochTrustedKeys],
    checkpoint_trust_policy: CheckpointTrustPolicy,
    key_set_epoch_policy: KeySetEpochPolicy,
    expected_trust_root: &GovernanceTrustRootBinding,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> MunioExitCode {
    let context = match AnchorVerificationContext::new_with_epoch_trusted_keys(
        verifier,
        expected_anchor_id,
        expected_profile,
        expected_suite,
        expected_epoch_trusted_keys,
        checkpoint_trust_policy,
        key_set_epoch_policy,
        expected_trust_root,
    ) {
        Ok(ctx) => ctx,
        Err(err) => {
            return emit_approver_error(requested_output_format(args), stdout, stderr, &err);
        }
    };
    run_os_with_context(args, Some(context), stdout, stderr)
}

/// Execute the `munio-approve` CLI with OS-native arguments and an optional
/// [`AnchorVerificationContext`] enabling `anchor verify-log` (carrying the cryptographic
/// [`SignatureVerifier`] plus optional verified non-genesis profile selection, reduced-suite
/// exception, and governance trust-root binding witnesses).
///
/// When `context` is `None`, only standalone subcommands (`help`, `version`, `anchor init`,
/// `anchor status`, `anchor inspect-log`) are advertised and accepted; `anchor verify-log` is
/// rejected as an unknown anchor subcommand.
///
/// Path arguments (`--anchor-dir`, `--trust-config`, `--high-water`) preserve OS-native non-UTF-8
/// paths in both separate (`--flag <path>`) and inline (`--flag=<path>`) forms on Unix and
/// Windows; on other platforms without raw byte or UTF-16 `OsStr` splitting, pass non-UTF-8 paths
/// as separate arguments (`--flag <path>`). Non-UTF-8 flags or identifiers fail closed with
/// [`MunioExitCode::UsageError`] without panicking.
#[must_use]
pub fn run_os_with_context<Out: Write, ErrOut: Write>(
    args: &[OsString],
    context: Option<AnchorVerificationContext<'_>>,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> MunioExitCode {
    let usage = usage_text(context.is_some());
    if args.is_empty() {
        let _ = writeln!(stderr, "{usage}");
        return MunioExitCode::UsageError;
    }
    let error_format = requested_output_format(args);
    let cmd = match os_arg_to_str(&args[0], "command", error_format, stdout, stderr) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match cmd {
        "help" | "--help" | "-h" => {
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
        "version" | "--version" | "-V" => handle_version(&args[1..], usage, stdout, stderr),
        "anchor" => handle_anchor(&args[1..], context, usage, stdout, stderr),
        unknown => {
            let escaped = format_escaped_bounded(unknown, MAX_DISPLAY_BYTES);
            emit_cli_error(
                error_format,
                stdout,
                stderr,
                MunioExitCode::UsageError,
                "usage_error",
                &format!("unknown command {escaped}"),
            )
        }
    }
}

#[cfg(test)]
mod tests;

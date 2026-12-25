#[cfg(windows)]
use std::borrow::Cow;
use std::collections::BTreeMap;
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};

use munio_contracts::digest::DOMAIN_BOUND_ANCHOR_KEY_SHA512_TAG;
#[cfg(unix)]
use munio_contracts::digest::Sha512Digest;
#[cfg(unix)]
use munio_contracts::ids::TenantId;
use munio_contracts::mcj1::{JsonValue, MCJ1_MAX_SAFE_INT, parse as parse_mcj1};
use munio_crypto::digest::try_sha512_parts;
use munio_crypto::registry::GovernanceTrustRootBinding;
use munio_crypto::verify::{
    GovernanceTrustRootEntry, GovernanceTrustRootRegister, TrustedComponentKey,
};
#[cfg(unix)]
use munio_custody::sign::SignatureSigner;
#[cfg(unix)]
use munio_trust_anchor::fs_guard::{ChildStat, TrustedDirHandle};
#[cfg(unix)]
use munio_trust_anchor::{
    AnchorAuthorityConfig, FileAnchorAuthority, FileTenantHighWaterStore, GENESIS_PREV_DIGEST,
    HighWaterResetAuditHead, HighWaterResetAuditRecord, HighWaterResetAuditSink, HighWaterStoreId,
};
use munio_trust_anchor::{AnchorId, CheckpointTrustBinding, MAX_LOG_BYTES_CEILING};

use super::*;
#[cfg(unix)]
use crate::args::requested_output_format;
#[cfg(windows)]
use crate::args::split_flag_arg;
use crate::args::{parse_max_log_bytes, split_wide_flag_units};
#[cfg(unix)]
use crate::commands::validate_trust_config_keys;
use crate::commands::{authenticated_verification_mode, format_compiled_features_text};
use crate::output::{
    STANDALONE_USAGE, VERIFIER_USAGE, map_approver_error_exit, map_approver_error_reason,
    usage_text,
};
#[cfg(unix)]
use crate::output::{emit_json, json_non_negative_int};
#[cfg(unix)]
use crate::principal::{
    APPROVER_PRINCIPAL_FILE, ApproverAnchorHost, BoundGovernanceKey, TRUST_CONFIG_MAX_BYTES,
    attach_approver_cleanup_error, decode_hex_bytes, install_principal_file_no_replace,
    install_principal_file_no_replace_with_seq, is_recoverable_principal_hard_link,
    is_valid_owned_principal_staging_stat, load_trust_config, principal_fault_injection,
    read_bound_principal_policy, validate_prelock_principal_state,
};
use crate::principal::{
    AnchorVerificationContext, ApproverPrincipalConfig, BoundAnchorKey, BoundCheckpointPolicy,
    BoundGovernanceTrustRoot, PRINCIPAL_FILE_MAX_BYTES, PRINCIPAL_SCHEMA, bind_anchor_principal,
    bound_epoch_anchor_keys_to_json, expected_public_key_len, is_approver_principal_temp_filename,
    map_dir_custody_error, map_guard_error, map_trust_config_guard_error, parse_bound_anchor_keys,
    parse_bound_epoch_anchor_keys, parse_bound_governance_keys, parse_key_list,
    parse_principal_policy, read_bound_principal, serialize_principal_policy,
    validate_bound_anchor_key_set, validate_epoch_anchor_keys_against_checkpoint_policy,
};
#[cfg(unix)]
use munio_trust_anchor::fs_guard;
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[cfg(unix)]
fn create_test_restricted_dir(path: &Path) -> Result<(), io::Error> {
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(path)
}

fn hex_repeat(byte: u8, len: usize) -> String {
    format!("{byte:02x}").repeat(len)
}

fn test_pk_len(algorithm: &str) -> usize {
    expected_public_key_len(algorithm).unwrap_or(32)
}

fn test_pk_bytes(algorithm: &str, fill: u8) -> Vec<u8> {
    vec![fill; test_pk_len(algorithm)]
}

#[cfg(unix)]
fn test_pk_hex(algorithm: &str, fill: u8) -> String {
    hex_repeat(fill, test_pk_len(algorithm))
}

fn sample_single_bound_key() -> TrustedComponentKey {
    TrustedComponentKey {
        algorithm: String::from("ed25519"),
        key_id: String::from("anc-0"),
        public_key: test_pk_bytes("ed25519", 0xaa),
    }
}

fn sample_single_bound_governance_key() -> TrustedComponentKey {
    TrustedComponentKey {
        algorithm: String::from("ed25519"),
        key_id: String::from("gov-0"),
        public_key: test_pk_bytes("ed25519", 0x00),
    }
}

fn sample_governance_trust_root_keys() -> Vec<TrustedComponentKey> {
    vec![
        sample_single_bound_governance_key(),
        TrustedComponentKey {
            algorithm: String::from("ml-dsa-65"),
            key_id: String::from("gov-1"),
            public_key: test_pk_bytes("ml-dsa-65", 0x22),
        },
        TrustedComponentKey {
            algorithm: String::from("slh-dsa-sha2-192s"),
            key_id: String::from("gov-2"),
            public_key: test_pk_bytes("slh-dsa-sha2-192s", 0x44),
        },
    ]
}

fn sample_governance_trust_root_binding()
-> Result<GovernanceTrustRootBinding, Box<dyn std::error::Error>> {
    let reg =
        GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
            root_epoch: 1,
            governance_suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            trusted_keys: sample_governance_trust_root_keys(),
        }])?;
    Ok(reg.active_root().binding())
}

fn sample_bound_governance_trust_root()
-> Result<BoundGovernanceTrustRoot, Box<dyn std::error::Error>> {
    Ok(BoundGovernanceTrustRoot::from_binding(
        &sample_governance_trust_root_binding()?,
    ))
}

#[cfg(unix)]
fn sample_governance_trust_root_json() -> String {
    format!(
        "{{\"governance_suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"root_epoch\":1,\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"gov-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"gov-1\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"gov-2\",\"public_key_hex\":\"{}\"}}]}}",
        test_pk_hex("ed25519", 0x00),
        test_pk_hex("ml-dsa-65", 0x22),
        test_pk_hex("slh-dsa-sha2-192s", 0x44),
    )
}

fn sample_bound_checkpoint_policy() -> BoundCheckpointPolicy {
    BoundCheckpointPolicy {
        trust_root_id: 1,
        role_id: 1,
        key_set_epoch_min: 1,
        key_set_epoch_max: 1,
    }
}

fn sample_checkpoint_trust_policy() -> CheckpointTrustPolicy {
    CheckpointTrustPolicy::Pinned(CheckpointTrustBinding {
        trust_root_id: 1,
        role_id: 1,
    })
}

fn sample_key_set_epoch_policy() -> KeySetEpochPolicy {
    KeySetEpochPolicy::Exact(1)
}

#[cfg(unix)]
fn sample_bound_checkpoint_policy_json() -> &'static str {
    "{\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"role_id\":1,\"trust_root_id\":1}"
}

fn sample_anchor_id() -> Result<AnchorId, TrustAnchorError> {
    AnchorId::from_bytes([0x11; 32])
}

#[cfg(unix)]
fn read_anchor_id_from_dir(anchor_dir: &Path) -> Result<AnchorId, Box<dyn std::error::Error>> {
    let raw = fs::read_to_string(anchor_dir.join(".munio-anchor-id"))?;
    let line = raw
        .strip_suffix('\n')
        .ok_or("anchor id file missing trailing LF")?;
    let hex = line
        .strip_prefix("anchor-id-v1|")
        .ok_or("anchor id file prefix mismatch")?;
    Ok(AnchorId::from_hex(hex)?)
}

#[cfg(unix)]
fn extract_anchor_dir_arg(args: &[OsString]) -> Option<PathBuf> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--anchor-dir" {
            return iter.next().map(PathBuf::from);
        }
        if let Some(s) = arg.to_str()
            && let Some(val) = s.strip_prefix("--anchor-dir=")
        {
            return Some(PathBuf::from(val));
        }
    }
    None
}

#[cfg(unix)]
struct TestResetAuditSink {
    heads: std::sync::Mutex<BTreeMap<HighWaterStoreId, HighWaterResetAuditHead>>,
}

#[cfg(unix)]
impl TestResetAuditSink {
    fn new() -> Self {
        Self {
            heads: std::sync::Mutex::new(BTreeMap::new()),
        }
    }
}

#[cfg(unix)]
impl HighWaterResetAuditSink for TestResetAuditSink {
    fn latest_head(
        &self,
        store_id: HighWaterStoreId,
    ) -> Result<Option<HighWaterResetAuditHead>, TrustAnchorError> {
        let guard = self
            .heads
            .lock()
            .map_err(|_| TrustAnchorError::CorruptLog("test reset audit sink lock poisoned"))?;
        Ok(guard.get(&store_id).copied())
    }

    fn record_reset_audit(
        &self,
        record: &HighWaterResetAuditRecord,
    ) -> Result<(), TrustAnchorError> {
        let mut guard = self
            .heads
            .lock()
            .map_err(|_| TrustAnchorError::CorruptLog("test reset audit sink lock poisoned"))?;
        let next_head = record.head();
        match guard.get(&record.store_id) {
            None => {
                if record.sequence != 1 || record.prev_record_sha512 != GENESIS_PREV_DIGEST {
                    return Err(TrustAnchorError::CorruptLog(
                        "external reset audit sink requires genesis sequence 1",
                    ));
                }
                guard.insert(record.store_id, next_head);
                Ok(())
            }
            Some(existing) if existing == &next_head => Ok(()),
            Some(existing) => {
                if existing.sequence.checked_add(1) != Some(record.sequence)
                    || record.prev_record_sha512 != existing.record_sha512
                {
                    return Err(TrustAnchorError::CorruptLog(
                        "external reset audit sink sequence or chain digest mismatch",
                    ));
                }
                guard.insert(record.store_id, next_head);
                Ok(())
            }
        }
    }
}

#[cfg(unix)]
fn run_os_with_default_verifier(
    args: &[OsString],
    verifier: &dyn SignatureVerifier,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> MunioExitCode {
    let expected_anchor_id =
        match extract_anchor_dir_arg(args).and_then(|dir| read_anchor_id_from_dir(&dir).ok()) {
            Some(id) => id,
            None => match sample_anchor_id() {
                Ok(id) => id,
                Err(_) => return MunioExitCode::GeneralError,
            },
        };
    let expected_epoch_keys = [EpochTrustedKeys::new(1, sample_full_suite_bound_keys())];
    let Ok(expected_root) = sample_governance_trust_root_binding() else {
        return MunioExitCode::GeneralError;
    };
    run_os_with_verifier(
        args,
        verifier,
        expected_anchor_id,
        CryptoProfile::HybridDefenseInDepth,
        SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
        &expected_epoch_keys,
        sample_checkpoint_trust_policy(),
        sample_key_set_epoch_policy(),
        &expected_root,
        stdout,
        stderr,
    )
}

#[cfg(unix)]
fn run_os_with_default_verifier_and_sink(
    args: &[OsString],
    verifier: &dyn SignatureVerifier,
    sink: std::sync::Arc<dyn HighWaterResetAuditSink>,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> MunioExitCode {
    let expected_anchor_id =
        match extract_anchor_dir_arg(args).and_then(|dir| read_anchor_id_from_dir(&dir).ok()) {
            Some(id) => id,
            None => match sample_anchor_id() {
                Ok(id) => id,
                Err(_) => return MunioExitCode::GeneralError,
            },
        };
    let Ok(bound_keys) = sample_full_suite_bound_keys()
        .into_iter()
        .map(|key| BoundAnchorKey::from_trusted_key(&key))
        .collect::<Result<Vec<_>, _>>()
    else {
        return MunioExitCode::GeneralError;
    };
    let Ok(expected_root) = sample_governance_trust_root_binding() else {
        return MunioExitCode::GeneralError;
    };
    let Ok(ctx) = AnchorVerificationContext::new(
        verifier,
        expected_anchor_id,
        CryptoProfile::HybridDefenseInDepth,
        SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
        [(1, bound_keys)],
        sample_checkpoint_trust_policy(),
        sample_key_set_epoch_policy(),
        &expected_root,
    ) else {
        return MunioExitCode::GeneralError;
    };
    let ctx = ctx.with_reset_audit_sink(sink);
    run_os_with_context(args, Some(ctx), stdout, stderr)
}

#[cfg(unix)]
fn run_cli_with_default_verifier_and_sink(
    args: &[&str],
    sink: std::sync::Arc<dyn HighWaterResetAuditSink>,
) -> (MunioExitCode, String, String) {
    let owned: Vec<OsString> = args.iter().map(OsString::from).collect();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_os_with_default_verifier_and_sink(
        &owned,
        &AlwaysAcceptVerifier,
        sink,
        &mut out,
        &mut err,
    );
    (
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

fn sample_full_suite_bound_keys() -> Vec<TrustedComponentKey> {
    vec![
        TrustedComponentKey {
            algorithm: String::from("ed25519"),
            key_id: String::from("anc-0"),
            public_key: test_pk_bytes("ed25519", 0xaa),
        },
        TrustedComponentKey {
            algorithm: String::from("ml-dsa-65"),
            key_id: String::from("anc-1"),
            public_key: test_pk_bytes("ml-dsa-65", 0x11),
        },
        TrustedComponentKey {
            algorithm: String::from("slh-dsa-sha2-192s"),
            key_id: String::from("anc-2"),
            public_key: test_pk_bytes("slh-dsa-sha2-192s", 0x55),
        },
    ]
}

fn pid(raw: &str) -> Result<PrincipalId, Box<dyn std::error::Error>> {
    Ok(PrincipalId::parse(raw)?)
}

#[cfg(unix)]
fn sample_trust_config_json() -> String {
    format!(
        "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"anc-1\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"anc-2\",\"public_key_hex\":\"{}\"}}]}}],\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"gov-0\",\"public_key_hex\":\"{}\"}}],\"governance_trust_root\":{},\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n",
        test_pk_hex("ed25519", 0xaa),
        test_pk_hex("ml-dsa-65", 0x11),
        test_pk_hex("slh-dsa-sha2-192s", 0x55),
        test_pk_hex("ed25519", 0x00),
        sample_governance_trust_root_json(),
    )
}

#[test]
fn principal_config_enforces_strict_separation() -> TestResult {
    let anchor = pid("anchor:approver-01")?;
    let mgmt = pid("mgmt:repository-01")?;
    let cfg = ApproverPrincipalConfig::new(anchor.clone(), [mgmt.clone()])?;
    assert_eq!(cfg.authority_principal(), &anchor);
    assert!(!cfg.allow_empty_excluded_principals());
    assert!(cfg.excluded_principals().contains(&mgmt));
    assert!(cfg.bound_epoch_anchor_keys().is_empty());
    assert!(cfg.ensure_distinct_from(&mgmt).is_ok());
    assert_eq!(
        cfg.ensure_distinct_from(&anchor),
        Err(ApproverError::PrincipalOverlap {
            principal: anchor.clone()
        })
    );

    // Empty excluded principals fail closed unless explicitly opted in.
    assert_eq!(
        ApproverPrincipalConfig::new(anchor.clone(), []),
        Err(ApproverError::EmptyExcludedPrincipals)
    );
    let opt_in = ApproverPrincipalConfig::new_allowing_empty_exclusions(anchor.clone());
    assert!(opt_in.allow_empty_excluded_principals());
    assert!(opt_in.excluded_principals().is_empty());

    // Bound per-epoch anchor key pinning & verification.
    let key_a = TrustedComponentKey {
        algorithm: String::from("ed25519"),
        key_id: String::from("anc-0"),
        public_key: vec![0xaa, 0xbb, 0xcc, 0xdd],
    };
    let key_b = TrustedComponentKey {
        algorithm: String::from("ed25519"),
        key_id: String::from("anc-0"),
        public_key: vec![0x11, 0x22, 0x33, 0x44],
    };
    let epoch_a = [EpochTrustedKeys::new(1, vec![key_a.clone()])];
    let epoch_b = [EpochTrustedKeys::new(1, vec![key_b])];
    assert_eq!(
        cfg.verify_epoch_trusted_keys(&epoch_a),
        Err(ApproverError::UnboundAnchorKeys)
    );
    let pinned = cfg.clone().with_bound_epoch_trusted_keys(&epoch_a)?;
    assert_eq!(pinned.bound_epoch_anchor_keys().len(), 1);
    assert!(pinned.verify_epoch_trusted_keys(&epoch_a).is_ok());
    assert_eq!(
        pinned.verify_epoch_trusted_keys(&epoch_b),
        Err(ApproverError::TrustConfigKeyMismatch)
    );
    assert!(matches!(
        cfg.clone().with_bound_epoch_trusted_keys(&[]),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));
    assert!(matches!(
        cfg.clone()
            .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, vec![key_a.clone(), key_a])]),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));

    // Bound crypto policy pinning & verification.
    assert_eq!(cfg.bound_profile(), None);
    assert_eq!(cfg.bound_suite(), None);
    assert_eq!(
        cfg.verify_crypto_policy(
            CryptoProfile::HybridDefenseInDepth,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s
        ),
        Err(ApproverError::UnboundCryptoPolicy)
    );
    let policy_bound = cfg.with_bound_crypto_policy(
        CryptoProfile::HybridDefenseInDepth,
        SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
    );
    assert_eq!(
        policy_bound.bound_profile(),
        Some(CryptoProfile::HybridDefenseInDepth)
    );
    assert_eq!(
        policy_bound.bound_suite(),
        Some(SignatureSuite::Mns3Ed25519MlDsa65Slh192s)
    );
    assert!(
        policy_bound
            .verify_crypto_policy(
                CryptoProfile::HybridDefenseInDepth,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s
            )
            .is_ok()
    );
    assert_eq!(
        policy_bound.verify_crypto_policy(
            CryptoProfile::Cnsa2_0,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s
        ),
        Err(ApproverError::TrustConfigPolicyMismatch {
            bound_profile: CryptoProfile::HybridDefenseInDepth,
            bound_suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            supplied_profile: CryptoProfile::Cnsa2_0,
            supplied_suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
        })
    );
    assert_eq!(
        policy_bound.verify_crypto_policy(
            CryptoProfile::HybridDefenseInDepth,
            SignatureSuite::Mns2Ed25519MlDsa65
        ),
        Err(ApproverError::TrustConfigPolicyMismatch {
            bound_profile: CryptoProfile::HybridDefenseInDepth,
            bound_suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            supplied_profile: CryptoProfile::HybridDefenseInDepth,
            supplied_suite: SignatureSuite::Mns2Ed25519MlDsa65,
        })
    );

    let err = ApproverPrincipalConfig::new(mgmt.clone(), [mgmt.clone()]);
    assert_eq!(
        err,
        Err(ApproverError::PrincipalOverlap { principal: mgmt })
    );
    Ok(())
}

#[test]
fn error_display_and_exit_code_mapping_cover_variants() -> TestResult {
    let principal_one = pid("anchor:one")?;
    let principal_two = pid("anchor:two")?;
    let cases = [
        (
            ApproverError::InvalidPrincipal(String::from("bad")),
            MunioExitCode::ValidationError,
            "invalid_principal",
        ),
        (
            ApproverError::EmptyExcludedPrincipals,
            MunioExitCode::ValidationError,
            "empty_excluded_principals",
        ),
        (
            ApproverError::PrincipalOverlap {
                principal: principal_one.clone(),
            },
            MunioExitCode::PolicyRefused,
            "principal_overlap",
        ),
        (
            ApproverError::PrincipalMismatch {
                bound: principal_one.clone(),
                requested: principal_two.clone(),
            },
            MunioExitCode::Conflict,
            "principal_mismatch",
        ),
        (
            ApproverError::PrincipalExclusionMismatch {
                bound_excluded: BTreeSet::from([principal_one]),
                requested_excluded: BTreeSet::from([principal_two]),
            },
            MunioExitCode::Conflict,
            "principal_exclusion_mismatch",
        ),
        (
            ApproverError::AllowEmptyExcludedMismatch {
                bound: false,
                requested: true,
            },
            MunioExitCode::Conflict,
            "allow_empty_excluded_mismatch",
        ),
        (
            ApproverError::GovernanceSeparationMismatch {
                bound: true,
                requested: false,
            },
            MunioExitCode::Conflict,
            "governance_separation_mismatch",
        ),
        (
            ApproverError::BoundEpochAnchorKeysMismatch {
                bound_epoch_count: 1,
                requested_epoch_count: 0,
            },
            MunioExitCode::Conflict,
            "bound_epoch_anchor_keys_mismatch",
        ),
        (
            ApproverError::UnboundAnchorKeys,
            MunioExitCode::PolicyRefused,
            "unbound_anchor_keys",
        ),
        (
            ApproverError::UnboundCryptoPolicy,
            MunioExitCode::PolicyRefused,
            "unbound_crypto_policy",
        ),
        (
            ApproverError::BoundCryptoPolicyMismatch {
                bound_profile: CryptoProfile::HybridDefenseInDepth,
                requested_profile: CryptoProfile::Cnsa2_0,
                bound_suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                requested_suite: SignatureSuite::Mns2Ed25519MlDsa65,
            },
            MunioExitCode::Conflict,
            "bound_crypto_policy_mismatch",
        ),
        (
            ApproverError::TrustConfigKeyMismatch,
            MunioExitCode::PolicyRefused,
            "trust_config_key_mismatch",
        ),
        (
            ApproverError::TrustConfigPolicyMismatch {
                bound_profile: CryptoProfile::HybridDefenseInDepth,
                bound_suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                supplied_profile: CryptoProfile::Cnsa2_0,
                supplied_suite: SignatureSuite::Mns2Ed25519MlDsa65,
            },
            MunioExitCode::PolicyRefused,
            "trust_config_policy_mismatch",
        ),
        (
            ApproverError::UnboundGovernanceKeys,
            MunioExitCode::PolicyRefused,
            "unbound_governance_keys",
        ),
        (
            ApproverError::BoundGovernanceKeysMismatch {
                bound_count: 1,
                requested_count: 2,
            },
            MunioExitCode::Conflict,
            "bound_governance_keys_mismatch",
        ),
        (
            ApproverError::BoundGovernanceTrustRootMismatch,
            MunioExitCode::Conflict,
            "bound_governance_trust_root_mismatch",
        ),
        (
            ApproverError::TrustConfigGovernanceKeyMismatch,
            MunioExitCode::PolicyRefused,
            "trust_config_governance_key_mismatch",
        ),
        (
            ApproverError::TrustConfigGovernanceTrustRootMismatch,
            MunioExitCode::PolicyRefused,
            "trust_config_governance_trust_root_mismatch",
        ),
        (
            ApproverError::UnboundCheckpointPolicy,
            MunioExitCode::PolicyRefused,
            "unbound_checkpoint_policy",
        ),
        (
            ApproverError::BoundCheckpointPolicyMismatch {
                bound: BoundCheckpointPolicy {
                    trust_root_id: 1,
                    role_id: 1,
                    key_set_epoch_min: 1,
                    key_set_epoch_max: 1,
                },
                requested: BoundCheckpointPolicy {
                    trust_root_id: 2,
                    role_id: 1,
                    key_set_epoch_min: 1,
                    key_set_epoch_max: 2,
                },
            },
            MunioExitCode::Conflict,
            "bound_checkpoint_policy_mismatch",
        ),
        (
            ApproverError::TrustConfigCheckpointPolicyMismatch {
                bound: BoundCheckpointPolicy {
                    trust_root_id: 1,
                    role_id: 1,
                    key_set_epoch_min: 1,
                    key_set_epoch_max: 1,
                },
                supplied: BoundCheckpointPolicy {
                    trust_root_id: 1,
                    role_id: 2,
                    key_set_epoch_min: 1,
                    key_set_epoch_max: 1,
                },
            },
            MunioExitCode::PolicyRefused,
            "trust_config_checkpoint_policy_mismatch",
        ),
        (
            ApproverError::InvalidCheckpointPolicy("unpinned"),
            MunioExitCode::PolicyRefused,
            "invalid_checkpoint_policy",
        ),
        (
            ApproverError::AnchorNotFound("anchor directory does not exist"),
            MunioExitCode::NotFound,
            "anchor_not_found",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::HighWaterStoreMissing),
            MunioExitCode::NotFound,
            "high_water_store_not_found",
        ),
        (
            ApproverError::GovernanceKeyOverlap,
            MunioExitCode::PolicyRefused,
            "governance_key_overlap",
        ),
        (
            ApproverError::CorruptPrincipalBinding("broken"),
            MunioExitCode::ValidationError,
            "corrupt_principal_binding",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::InvalidInput("bad input")),
            MunioExitCode::ValidationError,
            "trust_anchor_invalid_input",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::SigningFailed),
            MunioExitCode::ValidationError,
            "trust_anchor_signing_failed",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::VerificationFailed("bad sig")),
            MunioExitCode::ValidationError,
            "trust_anchor_verification_failed",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::StaleNonce),
            MunioExitCode::PolicyRefused,
            "trust_anchor_stale_nonce",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::TenantMismatch),
            MunioExitCode::ValidationError,
            "trust_anchor_tenant_mismatch",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::CoordinateMismatch),
            MunioExitCode::ValidationError,
            "trust_anchor_coordinate_mismatch",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::SequenceRegression {
                current: 2,
                candidate: 1,
            }),
            MunioExitCode::PolicyRefused,
            "trust_anchor_sequence_regression",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::SequenceJump {
                expected: 2,
                candidate: 4,
            }),
            MunioExitCode::PolicyRefused,
            "trust_anchor_sequence_jump",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::Conflict { sequence: 1 }),
            MunioExitCode::Conflict,
            "anchor_conflict",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::EpochExhausted),
            MunioExitCode::ValidationError,
            "trust_anchor_epoch_exhausted",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::ChainBroken { sequence: 3 }),
            MunioExitCode::ValidationError,
            "trust_anchor_chain_broken",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::LockContention),
            MunioExitCode::Conflict,
            "anchor_lock_contention",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::CorruptLog("bad log")),
            MunioExitCode::ValidationError,
            "trust_anchor_corrupt_log",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::HardLinkedEntry("nlink=2")),
            MunioExitCode::ValidationError,
            "trust_anchor_hard_linked_entry",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::MissingHighWaterRecord),
            MunioExitCode::PolicyRefused,
            "trust_anchor_missing_high_water_record",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::HighWaterStoreMissing),
            MunioExitCode::NotFound,
            "high_water_store_not_found",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::CapacityExceeded("full")),
            MunioExitCode::ValidationError,
            "trust_anchor_capacity_exceeded",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::ReplaySpanExceedsLimit {
                required_span: 50,
                max_replay_entries: 10,
            }),
            MunioExitCode::PolicyRefused,
            "trust_anchor_replay_span_exceeds_limit",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::NonceQuotaExhausted),
            MunioExitCode::ValidationError,
            "trust_anchor_nonce_quota_exhausted",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::HistoryCompacted {
                earliest_retained: 5,
                requested: 2,
            }),
            MunioExitCode::PolicyRefused,
            "trust_anchor_history_compacted",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::UnsupportedPlatform("non-unix")),
            MunioExitCode::GeneralError,
            "unsupported_platform",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::Io(String::from("fs io"))),
            MunioExitCode::GeneralError,
            "io_error",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::OutcomeUncertain(String::from(
                "ack timeout",
            ))),
            MunioExitCode::GeneralError,
            "anchor_outcome_uncertain",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::PostCommitSyncFailed(String::from(
                "fsync",
            ))),
            MunioExitCode::GeneralError,
            "post_commit_sync_failed",
        ),
        (
            ApproverError::TrustAnchor(TrustAnchorError::RollbackFailed {
                primary: String::from("write"),
                rollback: String::from("truncate"),
            }),
            MunioExitCode::GeneralError,
            "rollback_failed",
        ),
        (
            ApproverError::OutcomeUncertain(String::from("post-link sync")),
            MunioExitCode::GeneralError,
            "approver_outcome_uncertain",
        ),
        (
            ApproverError::Io(String::from("disk")),
            MunioExitCode::GeneralError,
            "io_error",
        ),
    ];
    for (err, expected_exit, expected_reason) in cases {
        assert!(!err.to_string().is_empty());
        assert_eq!(map_approver_error_exit(&err), expected_exit);
        assert_eq!(map_approver_error_reason(&err), expected_reason);
    }
    Ok(())
}

#[cfg(unix)]
struct TempDir(PathBuf);

#[cfg(unix)]
impl TempDir {
    fn new(prefix: &str) -> Result<Self, io::Error> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        for var in ["MUNIO_TEST_TMPDIR", "CARGO_TARGET_TMPDIR"] {
            if let Some(val) = std::env::var_os(var).filter(|v| !v.is_empty()) {
                candidates.push(PathBuf::from(val));
            }
        }
        if let Some(target_dir) = std::env::var_os("CARGO_TARGET_DIR").filter(|v| !v.is_empty()) {
            candidates.push(PathBuf::from(target_dir).join("munio-test-tmp"));
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            candidates.push(PathBuf::from(home).join(".cache").join("munio-test-tmp"));
        }
        candidates.push(std::env::temp_dir());

        static TEST_TMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let mut last_err = io::Error::other("no safe temporary directory root available");
        for base in candidates {
            if let Err(err) = TrustedDirHandle::open_or_create_dir_all(&base) {
                last_err = io::Error::other(err.to_string());
                continue;
            }
            for _ in 0..64 {
                let seq = TEST_TMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
                let dir = base.join(format!("{prefix}-{pid}-{seq}"));
                match create_test_restricted_dir(&dir) {
                    Ok(()) => return Ok(Self(dir)),
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(err) => {
                        last_err = err;
                        break;
                    }
                }
            }
        }
        Err(last_err)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(unix)]
fn create_restricted_dir(path: &Path) -> Result<(), io::Error> {
    use std::os::unix::fs::DirBuilderExt as _;
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(path)
}

#[cfg(unix)]
fn write_restricted_file(path: &Path, bytes: &[u8]) -> Result<(), io::Error> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true).mode(0o600);
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(unix)]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(not(unix))]
#[test]
fn non_unix_platform_fails_closed_for_anchor_operations() -> TestResult {
    let dir = std::env::temp_dir().join("munio-approver-non-unix");
    let cfg = ApproverPrincipalConfig::new_allowing_empty_exclusions(pid("anchor:host-01")?);
    assert!(matches!(
        bind_anchor_principal(&dir, &cfg),
        Err(ApproverError::TrustAnchor(
            TrustAnchorError::UnsupportedPlatform(_)
        ))
    ));
    assert!(matches!(
        read_bound_principal(&dir),
        Err(ApproverError::TrustAnchor(
            TrustAnchorError::UnsupportedPlatform(_)
        ))
    ));
    let trust_cfg_path = dir.join("trust.json");
    let trust_cfg_str = trust_cfg_path.to_string_lossy().into_owned();
    let dir_str = dir.to_string_lossy().into_owned();
    let (code, _, _) = run_cli(&[
        "anchor",
        "init",
        "--anchor-dir",
        &dir_str,
        "--principal",
        "anchor:host-01",
        "--allow-no-excluded-principals",
        "--trust-config",
        &trust_cfg_str,
    ]);
    assert_eq!(code, MunioExitCode::GeneralError);
    Ok(())
}

fn run_cli(args: &[&str]) -> (MunioExitCode, String, String) {
    let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_os_with_context(&os_args, None, &mut out, &mut err);
    (
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

#[cfg(unix)]
fn run_cli_with_default_verifier(args: &[&str]) -> (MunioExitCode, String, String) {
    let owned: Vec<OsString> = args.iter().map(OsString::from).collect();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_os_with_default_verifier(&owned, &AlwaysAcceptVerifier, &mut out, &mut err);
    (
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

#[cfg(unix)]
#[test]
fn principal_binding_and_cli_cover_all_flag_and_error_paths() -> TestResult {
    let dir = TempDir::new("munio-approver-cli")?;
    let anchor_dir = dir.path().join("anchor");
    let anchor_str = anchor_dir.to_string_lossy().into_owned();
    let trust_cfg_path = dir.path().join("trust.json");
    write_restricted_file(&trust_cfg_path, sample_trust_config_json().as_bytes())?;
    let trust_cfg_str = trust_cfg_path.to_string_lossy().into_owned();
    let tenant = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";

    // File where directory expected -> TrustAnchor(CorruptLog); directory where principal file
    // expected -> CorruptPrincipalBinding.
    let file_as_dir = dir.path().join("not-a-dir");
    write_restricted_file(&file_as_dir, b"x")?;
    assert!(matches!(
        read_bound_principal(&file_as_dir),
        Err(ApproverError::TrustAnchor(TrustAnchorError::CorruptLog(_)))
    ));

    let dir_as_principal = dir.path().join("dir-as-principal");
    munio_trust_anchor::initialize_anchor_dir(&dir_as_principal)?;
    create_test_restricted_dir(&dir_as_principal.join(APPROVER_PRINCIPAL_FILE))?;
    assert!(matches!(
        read_bound_principal(&dir_as_principal),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));

    #[cfg(unix)]
    {
        let real_dir = dir.path().join("real-dir");
        create_test_restricted_dir(&real_dir)?;
        let sym_dir = dir.path().join("sym-dir");
        std::os::unix::fs::symlink(&real_dir, &sym_dir)?;
        assert!(matches!(
            read_bound_principal(&sym_dir),
            Err(ApproverError::TrustAnchor(TrustAnchorError::CorruptLog(_)))
        ));
    }

    // CLI help / init argument error paths.
    for bad_args in [
        vec!["help", "extra"],
        vec!["--help", "extra"],
        vec!["-h", "extra"],
        vec!["anchor", "init", "--anchor-dir"],
        vec!["anchor", "init", "--anchor-dir", "--principal"],
        vec!["anchor", "init", "--principal"],
        vec!["anchor", "init", "--principal", "--output"],
        vec!["anchor", "init", "--exclude-principal"],
        vec!["anchor", "init", "--trust-config"],
        vec![
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "anchor:a",
            "--exclude-principal",
            "mgmt:dup",
            "--exclude-principal",
            "mgmt:dup",
        ],
        vec![
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "anchor:a",
            "--exclude-principal",
            "mgmt:a",
            "--allow-no-excluded-principals",
        ],
        vec![
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "anchor:a",
            "--allow-no-excluded-principals",
            "--allow-no-excluded-principals",
        ],
        vec![
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "anchor:a",
            "--allow-no-excluded-principals",
            "--trust-config",
            &trust_cfg_str,
            "--trust-config",
            &trust_cfg_str,
        ],
        vec![
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "anchor:a",
            "--allow-no-excluded-principals",
            "--allow-unbound-anchor-keys",
        ],
        vec![
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "anchor:a",
            "--allow-no-excluded-principals",
        ],
        vec![
            "anchor",
            "status",
            "--anchor-dir",
            &anchor_str,
            "--max-log-bytes",
            "4096",
        ],
        vec!["anchor", "init", "-o"],
        vec!["anchor", "init", "-o", "yaml"],
        vec!["anchor", "init", "--bogus"],
        vec!["anchor", "init", "--principal", "anchor:a"],
        vec!["anchor", "init", "--anchor-dir", &anchor_str],
    ] {
        assert_eq!(run_cli(&bad_args).0, MunioExitCode::UsageError);
    }

    // Init without excluded principals and without explicit opt-in fails closed as UsageError.
    let (code, out, _) = run_cli(&[
        "anchor",
        "init",
        "--anchor-dir",
        &anchor_str,
        "--principal",
        "anchor:host-01",
        "--trust-config",
        &trust_cfg_str,
        "-o",
        "json",
    ]);
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(out.contains("\"status\":\"error\""));
    assert!(out.contains("\"reason\":\"usage_error\""));

    // Init with valid principal, excluded principal, and bound trust config persists cleanly.
    let (code, out, _) = run_cli(&[
        "anchor",
        "init",
        "--anchor-dir",
        &anchor_str,
        "--principal",
        "anchor:host-01",
        "--exclude-principal",
        "mgmt:host-01",
        "--trust-config",
        &trust_cfg_str,
        "-o",
        "json",
    ]);
    assert_eq!(code, MunioExitCode::Ok);
    assert!(out.contains("anchor:host-01"));
    assert!(out.contains("\"status\":\"initialized\""));
    assert!(out.contains("\"allow_empty_excluded_principals\":false"));
    assert!(out.contains("\"excluded_principals\":[\"mgmt:host-01\"]"));
    assert!(out.contains(
            "\"bound_epoch_anchor_keys\":[{\"key_set_epoch\":1,\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\""
        ));
    let persisted = read_bound_principal_policy(&anchor_dir)?;
    assert_eq!(persisted.authority_principal().as_str(), "anchor:host-01");
    assert!(!persisted.allow_empty_excluded_principals());
    assert_eq!(persisted.bound_epoch_anchor_keys().len(), 1);
    assert_eq!(
        persisted
            .bound_epoch_anchor_keys()
            .get(&1)
            .map(BTreeSet::len),
        Some(3)
    );
    assert!(
        persisted
            .excluded_principals()
            .contains(&pid("mgmt:host-01")?)
    );

    // Re-bind idempotently with matching policy returns Ok and reports already_bound.
    let (code, out, _) = run_cli(&[
        "anchor",
        "init",
        "--anchor-dir",
        &anchor_str,
        "--principal",
        "anchor:host-01",
        "--exclude-principal",
        "mgmt:host-01",
        "--trust-config",
        &trust_cfg_str,
    ]);
    assert_eq!(code, MunioExitCode::Ok);
    assert!(out.contains("already bound"));

    // Re-bind via library API requesting unbound keys or unbound crypto policy fails closed
    // before touching disk; re-bind with mismatched bound keys or crypto policy fails closed
    // with Conflict.
    let unbound_rebind_cfg =
        ApproverPrincipalConfig::new(pid("anchor:host-01")?, [pid("mgmt:host-01")?])?;
    assert_eq!(
        bind_anchor_principal(&anchor_dir, &unbound_rebind_cfg),
        Err(ApproverError::UnboundAnchorKeys)
    );
    let keys_only_rebind_cfg =
        unbound_rebind_cfg
            .clone()
            .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(
                1,
                sample_full_suite_bound_keys(),
            )])?;
    assert_eq!(
        bind_anchor_principal(&anchor_dir, &keys_only_rebind_cfg),
        Err(ApproverError::UnboundCryptoPolicy)
    );
    let no_gov_rebind_cfg = keys_only_rebind_cfg.clone().with_bound_crypto_policy(
        CryptoProfile::HybridDefenseInDepth,
        SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
    );
    assert_eq!(
        bind_anchor_principal(&anchor_dir, &no_gov_rebind_cfg),
        Err(ApproverError::UnboundGovernanceKeys)
    );
    let no_gov_root_rebind_cfg = no_gov_rebind_cfg
        .with_bound_trusted_governance_keys(&[sample_single_bound_governance_key()])?;
    assert_eq!(
        bind_anchor_principal(&anchor_dir, &no_gov_root_rebind_cfg),
        Err(ApproverError::UnboundGovernanceTrustRoot)
    );
    let no_ckpt_rebind_cfg = no_gov_root_rebind_cfg
        .with_bound_governance_trust_root(sample_bound_governance_trust_root()?);
    assert_eq!(
        bind_anchor_principal(&anchor_dir, &no_ckpt_rebind_cfg),
        Err(ApproverError::UnboundCheckpointPolicy)
    );
    let wrong_keys_rebind_cfg = unbound_rebind_cfg
        .clone()
        .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(
            1,
            vec![sample_single_bound_key()],
        )])?
        .with_bound_trusted_governance_keys(&[sample_single_bound_governance_key()])?
        .with_bound_governance_trust_root(sample_bound_governance_trust_root()?)
        .with_bound_crypto_policy(
            CryptoProfile::HybridDefenseInDepth,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
        )
        .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;
    assert!(matches!(
        bind_anchor_principal(&anchor_dir, &wrong_keys_rebind_cfg),
        Err(ApproverError::BoundEpochAnchorKeysMismatch {
            bound_epoch_count: 1,
            requested_epoch_count: 1
        })
    ));
    let wrong_policy_rebind_cfg = keys_only_rebind_cfg
        .with_bound_trusted_governance_keys(&sample_governance_trust_root_keys())?
        .with_bound_governance_trust_root(sample_bound_governance_trust_root()?)
        .with_bound_crypto_policy(
            CryptoProfile::HybridDefenseInDepth,
            SignatureSuite::Mns2Ed25519MlDsa65,
        )
        .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;
    assert!(matches!(
        bind_anchor_principal(&anchor_dir, &wrong_policy_rebind_cfg),
        Err(ApproverError::BoundCryptoPolicyMismatch { .. })
    ));

    // Re-bind switching to --allow-no-excluded-principals fails closed with Conflict.
    let (code, out, _) = run_cli(&[
        "anchor",
        "init",
        "--anchor-dir",
        &anchor_str,
        "--principal",
        "anchor:host-01",
        "--allow-no-excluded-principals",
        "--trust-config",
        &trust_cfg_str,
        "-o",
        "json",
    ]);
    assert_eq!(code, MunioExitCode::Conflict);
    assert!(out.contains("\"reason\":\"allow_empty_excluded_mismatch\""));

    // Re-bind with a different excluded principal fails closed with Conflict.
    let (code, out, _) = run_cli(&[
        "anchor",
        "init",
        "--anchor-dir",
        &anchor_str,
        "--principal",
        "anchor:host-01",
        "--exclude-principal",
        "mgmt:host-02",
        "--trust-config",
        &trust_cfg_str,
        "-o",
        "json",
    ]);
    assert_eq!(code, MunioExitCode::Conflict);
    assert!(out.contains("\"reason\":\"principal_exclusion_mismatch\""));

    // Re-bind with a different principal fails with Conflict.
    assert_eq!(
        run_cli(&[
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "anchor:host-02",
            "--exclude-principal",
            "mgmt:host-01",
            "--trust-config",
            &trust_cfg_str,
        ])
        .0,
        MunioExitCode::Conflict
    );

    // Init rejects trust-config with wrong suite algorithm count/order or overlapping governance key.
    let bad_order_tc = dir.path().join("bad-order-trust.json");
    let bad_order_json = format!(
        "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"anc-1\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"anc-2\",\"public_key_hex\":\"{}\"}}]}}],\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"gov-0\",\"public_key_hex\":\"{}\"}}],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n",
        test_pk_hex("ml-dsa-65", 0x11),
        test_pk_hex("ed25519", 0xaa),
        test_pk_hex("slh-dsa-sha2-192s", 0x55),
        test_pk_hex("ed25519", 0x00),
    );
    write_restricted_file(&bad_order_tc, bad_order_json.as_bytes())?;
    let bad_order_str = bad_order_tc.to_string_lossy().into_owned();
    let reject_dir = dir.path().join("rejected-trust-anchor");
    let reject_str = reject_dir.to_string_lossy().into_owned();
    let (code, out, _) = run_cli(&[
        "anchor",
        "init",
        "--anchor-dir",
        &reject_str,
        "--principal",
        "anchor:reject-01",
        "--allow-no-excluded-principals",
        "--trust-config",
        &bad_order_str,
        "-o",
        "json",
    ]);
    assert_eq!(code, MunioExitCode::ValidationError);
    assert!(out.contains("\"reason\":\"invalid_trust_config\""));
    assert!(!reject_dir.exists());

    let overlap_gov_tc = dir.path().join("overlap-gov-trust.json");
    let overlap_gov_json = format!(
        "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"anc-1\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"anc-2\",\"public_key_hex\":\"{}\"}}]}}],\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"{}\"}}],\"governance_trust_root\":{},\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n",
        test_pk_hex("ed25519", 0xaa),
        test_pk_hex("ml-dsa-65", 0x11),
        test_pk_hex("slh-dsa-sha2-192s", 0x55),
        test_pk_hex("ed25519", 0x00),
        sample_governance_trust_root_json(),
    );
    write_restricted_file(&overlap_gov_tc, overlap_gov_json.as_bytes())?;
    let overlap_gov_str = overlap_gov_tc.to_string_lossy().into_owned();
    let (code, out, _) = run_cli(&[
        "anchor",
        "init",
        "--anchor-dir",
        &reject_str,
        "--principal",
        "anchor:reject-01",
        "--allow-no-excluded-principals",
        "--trust-config",
        &overlap_gov_str,
        "-o",
        "json",
    ]);
    assert_eq!(code, MunioExitCode::PolicyRefused);
    assert!(out.contains("\"reason\":\"governance_key_overlap\""));
    assert!(!reject_dir.exists());

    // Binding via library API without bound keys or without bound crypto policy fails closed
    // before creating the directory; a tampered persisted binding with empty
    // bound_epoch_anchor_keys fails closed on read and verify-log.
    let unbound_dir = dir.path().join("unbound-anchor");
    let unbound_str = unbound_dir.to_string_lossy().into_owned();
    let unbound_cfg =
        ApproverPrincipalConfig::new_allowing_empty_exclusions(pid("anchor:unbound-01")?);
    assert_eq!(
        bind_anchor_principal(&unbound_dir, &unbound_cfg),
        Err(ApproverError::UnboundAnchorKeys)
    );
    assert!(!unbound_dir.exists());
    let no_policy_cfg = unbound_cfg.with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(
        1,
        vec![sample_single_bound_key()],
    )])?;
    assert_eq!(
        bind_anchor_principal(&unbound_dir, &no_policy_cfg),
        Err(ApproverError::UnboundCryptoPolicy)
    );
    assert!(!unbound_dir.exists());

    munio_trust_anchor::initialize_anchor_dir(&unbound_dir)?;
    write_restricted_file(
            &unbound_dir.join(APPROVER_PRINCIPAL_FILE),
            b"{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:unbound-01\",\"bound_checkpoint_policy\":{\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"role_id\":1,\"trust_root_id\":1},\"bound_epoch_anchor_keys\":[],\"bound_governance_keys\":[],\"bound_governance_trust_root\":null,\"excluded_principals\":[],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}\n",
        )?;
    assert!(matches!(
        read_bound_principal_policy(&unbound_dir),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let unbound_verify_args = vec![
        OsString::from("anchor"),
        OsString::from("verify-log"),
        OsString::from("--anchor-dir"),
        OsString::from(&unbound_str),
        OsString::from("--tenant"),
        OsString::from(tenant),
        OsString::from("--trust-config"),
        OsString::from(&trust_cfg_str),
        OsString::from("--no-rollback-check"),
        OsString::from("-o"),
        OsString::from("json"),
    ];
    assert_eq!(
        run_os_with_default_verifier(
            &unbound_verify_args,
            &AlwaysAcceptVerifier,
            &mut out_buf,
            &mut err_buf,
        ),
        MunioExitCode::ValidationError
    );
    assert!(String::from_utf8_lossy(&out_buf).contains("\"reason\":\"corrupt_principal_binding\""));

    // Mismatched trust-config key or crypto policy fails closed on verify-log once a verifier
    // is configured (standalone CLI without a verifier does not expose verify-log at all).
    let wrong_trust_cfg_path = dir.path().join("wrong-trust.json");
    let wrong_trust_json = format!(
        "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"anc-1\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"anc-2\",\"public_key_hex\":\"{}\"}}]}}],\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"gov-0\",\"public_key_hex\":\"{}\"}}],\"governance_trust_root\":{},\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n",
        test_pk_hex("ed25519", 0xde),
        test_pk_hex("ml-dsa-65", 0x11),
        test_pk_hex("slh-dsa-sha2-192s", 0x55),
        test_pk_hex("ed25519", 0x00),
        sample_governance_trust_root_json(),
    );
    write_restricted_file(&wrong_trust_cfg_path, wrong_trust_json.as_bytes())?;
    let wrong_trust_cfg_str = wrong_trust_cfg_path.to_string_lossy().into_owned();
    let (code, out, _) = run_cli(&[
        "anchor",
        "verify-log",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        tenant,
        "--trust-config",
        &wrong_trust_cfg_str,
        "--no-rollback-check",
        "-o",
        "json",
    ]);
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(out.contains("\"reason\":\"usage_error\""));
    assert!(out.contains("unknown anchor subcommand"));

    out_buf.clear();
    err_buf.clear();
    let wrong_key_args = vec![
        OsString::from("anchor"),
        OsString::from("verify-log"),
        OsString::from("--anchor-dir"),
        OsString::from(&anchor_str),
        OsString::from("--tenant"),
        OsString::from(tenant),
        OsString::from("--trust-config"),
        OsString::from(&wrong_trust_cfg_str),
        OsString::from("--no-rollback-check"),
        OsString::from("-o"),
        OsString::from("json"),
    ];
    assert_eq!(
        run_os_with_default_verifier(
            &wrong_key_args,
            &AlwaysAcceptVerifier,
            &mut out_buf,
            &mut err_buf,
        ),
        MunioExitCode::PolicyRefused
    );
    assert!(String::from_utf8_lossy(&out_buf).contains("\"reason\":\"trust_config_key_mismatch\""));

    let wrong_policy_tc_path = dir.path().join("wrong-policy-trust.json");
    let wrong_policy_json = format!(
        "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"anc-1\",\"public_key_hex\":\"{}\"}}]}}],\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"gov-0\",\"public_key_hex\":\"{}\"}}],\"governance_trust_root\":{},\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns2-ed25519-mldsa65-01\"}}\n",
        test_pk_hex("ed25519", 0xaa),
        test_pk_hex("ml-dsa-65", 0x11),
        test_pk_hex("ed25519", 0x00),
        sample_governance_trust_root_json(),
    );
    write_restricted_file(&wrong_policy_tc_path, wrong_policy_json.as_bytes())?;
    let wrong_policy_tc_str = wrong_policy_tc_path.to_string_lossy().into_owned();
    out_buf.clear();
    err_buf.clear();
    let wrong_policy_args = vec![
        OsString::from("anchor"),
        OsString::from("verify-log"),
        OsString::from("--anchor-dir"),
        OsString::from(&anchor_str),
        OsString::from("--tenant"),
        OsString::from(tenant),
        OsString::from("--trust-config"),
        OsString::from(&wrong_policy_tc_str),
        OsString::from("--no-rollback-check"),
        OsString::from("-o"),
        OsString::from("json"),
    ];
    assert_eq!(
        run_os_with_default_verifier(
            &wrong_policy_args,
            &AlwaysAcceptVerifier,
            &mut out_buf,
            &mut err_buf,
        ),
        MunioExitCode::PolicyRefused
    );
    assert!(
        String::from_utf8_lossy(&out_buf).contains("\"reason\":\"trust_config_policy_mismatch\"")
    );

    // CLI status argument error paths & text/json outputs (with & without tenant).
    for bad_args in [
        vec!["anchor", "status", "--anchor-dir"],
        vec!["anchor", "status", "--tenant"],
        vec!["anchor", "status", "--max-log-bytes"],
        vec!["anchor", "status", "--max-log-bytes", "0"],
        vec!["anchor", "status", "--max-log-bytes", "+5"],
        vec![
            "anchor",
            "status",
            "--max-log-bytes",
            "18446744073709551615",
        ],
        vec!["anchor", "status", "--max-log-bytes", "abc"],
        vec!["anchor", "status", "-o"],
        vec!["anchor", "status", "-o", "xml"],
        vec!["anchor", "status", "--bogus"],
        vec!["anchor", "status"],
    ] {
        assert_eq!(run_cli(&bad_args).0, MunioExitCode::UsageError);
    }
    let missing_str = dir.path().join("missing").to_string_lossy().into_owned();
    assert_eq!(
        run_cli(&["anchor", "status", "--anchor-dir", &missing_str]).0,
        MunioExitCode::NotFound
    );
    let (code, out, _) = run_cli(&[
        "anchor",
        "status",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        tenant,
        "--max-log-bytes",
        "65536",
    ]);
    assert_eq!(code, MunioExitCode::Ok);
    assert!(out.contains(
        "log_present=false entries=0 authenticated=false verification_mode=structural_only"
    ));
    assert!(!out.contains("latest_sequence"));
    let (code, out, _) = run_cli(&[
        "anchor",
        "status",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        tenant,
        "-o",
        "json",
    ]);
    assert_eq!(code, MunioExitCode::Ok);
    assert!(out.contains("\"log_present\":false"));
    assert!(out.contains("\"authenticated\":false"));
    assert!(out.contains("\"verification_mode\":\"structural_only\""));
    assert!(!out.contains("\"latest_sequence\""));

    // CLI inspect-log argument error paths & fail-closed behavior on absent log.
    for bad_args in [
        vec!["anchor", "inspect-log", "--anchor-dir"],
        vec!["anchor", "inspect-log", "--tenant"],
        vec!["anchor", "inspect-log", "--max-log-bytes"],
        vec!["anchor", "inspect-log", "--max-log-bytes", "0"],
        vec!["anchor", "inspect-log", "-o"],
        vec!["anchor", "inspect-log", "-o", "toml"],
        vec!["anchor", "inspect-log", "--bogus"],
        vec!["anchor", "inspect-log", "--tenant", tenant],
        vec!["anchor", "inspect-log", "--anchor-dir", &anchor_str],
    ] {
        assert_eq!(run_cli(&bad_args).0, MunioExitCode::UsageError);
    }
    assert_eq!(
        run_cli(&[
            "anchor",
            "inspect-log",
            "--anchor-dir",
            &missing_str,
            "--tenant",
            tenant,
        ])
        .0,
        MunioExitCode::NotFound
    );
    let (code, out, _) = run_cli(&[
        "anchor",
        "inspect-log",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        tenant,
        "-o",
        "json",
    ]);
    assert_eq!(code, MunioExitCode::ValidationError);
    assert!(out.contains("\"status\":\"error\""));
    assert!(out.contains("\"reason\":\"tenant_log_missing\""));
    assert!(!out.contains("\"verified\""));

    // CLI verify-log argument error paths (with verifier attached) and standalone rejection
    // when no verifier is attached.
    for bad_args in [
        vec!["anchor", "verify-log", "--anchor-dir"],
        vec!["anchor", "verify-log", "--tenant"],
        vec!["anchor", "verify-log", "--trust-config"],
        vec!["anchor", "verify-log", "--max-log-bytes"],
        vec!["anchor", "verify-log", "--max-log-bytes", "0"],
        vec!["anchor", "verify-log", "-o"],
        vec!["anchor", "verify-log", "-o", "toml"],
        vec!["anchor", "verify-log", "--bogus"],
        vec![
            "anchor",
            "verify-log",
            "--tenant",
            tenant,
            "--trust-config",
            &trust_cfg_str,
        ],
        vec![
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--trust-config",
            &trust_cfg_str,
        ],
        vec![
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
        ],
    ] {
        assert_eq!(
            run_cli_with_default_verifier(&bad_args).0,
            MunioExitCode::UsageError
        );
    }
    // Without a verifier backend, standalone CLI rejects `verify-log` as an unknown anchor
    // subcommand before touching disk; with a verifier configured, a missing directory returns
    // NotFound.
    let (code, _, err) = run_cli(&[
        "anchor",
        "verify-log",
        "--anchor-dir",
        &missing_str,
        "--tenant",
        tenant,
        "--trust-config",
        &trust_cfg_str,
        "--no-rollback-check",
    ]);
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(err.contains("unknown anchor subcommand"));
    out_buf.clear();
    err_buf.clear();
    assert_eq!(
        run_os_with_default_verifier(
            &[
                OsString::from("anchor"),
                OsString::from("verify-log"),
                OsString::from("--anchor-dir"),
                OsString::from(&missing_str),
                OsString::from("--tenant"),
                OsString::from(tenant),
                OsString::from("--trust-config"),
                OsString::from(&trust_cfg_str),
                OsString::from("--no-rollback-check"),
            ],
            &AlwaysAcceptVerifier,
            &mut out_buf,
            &mut err_buf,
        ),
        MunioExitCode::NotFound
    );
    let (code, _, err) = run_cli(&[
        "anchor",
        "verify-log",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        tenant,
        "--trust-config",
        &trust_cfg_str,
        "--no-rollback-check",
    ]);
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(err.contains("unknown anchor subcommand"));

    let (code, out, err) = run_cli(&[
        "anchor",
        "verify-log",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        tenant,
        "--trust-config",
        &trust_cfg_str,
        "--no-rollback-check",
        "-o",
        "json",
    ]);
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(out.contains("\"status\":\"error\""));
    assert!(out.contains("\"reason\":\"usage_error\""));
    assert!(out.contains("unknown anchor subcommand"));
    assert!(err.is_empty());

    // Missing anchor subcommand reports the exact available subcommand set for each mode.
    let (code, _, err) = run_cli(&["anchor"]);
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(err.contains("expected init, status, or inspect-log"));
    assert!(!err.contains("verify-log"));
    let (code, _, err) = run_cli_with_default_verifier(&["anchor"]);
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(err.contains(
        "expected init, status, inspect-log, verify-log, or reconcile-pending-highwater"
    ));

    // Corrupt tenant log triggers ValidationError in status & inspect-log.
    let tenant_log = anchor_dir
        .join("tenants")
        .join(format!("{tenant}.anchor.log"));
    write_restricted_file(&tenant_log, b"corrupt-no-newline")?;
    assert_eq!(
        run_cli(&[
            "anchor",
            "status",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
        ])
        .0,
        MunioExitCode::ValidationError
    );
    assert_eq!(
        run_cli(&[
            "anchor",
            "inspect-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
        ])
        .0,
        MunioExitCode::ValidationError
    );

    // `anchor serve` is not part of the CLI surface in either standalone or verifier mode.
    for serve_args in [
        vec!["anchor", "serve"],
        vec!["anchor", "serve", "--anchor-dir", &missing_str],
        vec!["anchor", "serve", "--anchor-dir", &anchor_str],
    ] {
        let (code, _, err) = run_cli(&serve_args);
        assert_eq!(code, MunioExitCode::UsageError);
        assert!(err.contains("unknown anchor subcommand"));
        let (code_v, _, err_v) = run_cli_with_default_verifier(&serve_args);
        assert_eq!(code_v, MunioExitCode::UsageError);
        assert!(err_v.contains("unknown anchor subcommand"));
    }
    let (code, out, err) = run_cli(&["anchor", "serve", "--anchor-dir", &anchor_str, "-o", "json"]);
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(out.contains("\"reason\":\"usage_error\""));
    assert!(out.contains("unknown anchor subcommand"));
    assert!(err.is_empty());

    Ok(())
}

#[cfg(unix)]
#[test]
fn principal_file_boundaries_no_replace_and_trust_config_validation() -> TestResult {
    let dir = TempDir::new("principal-bounds")?;
    let binding_path = dir.path().join(APPROVER_PRINCIPAL_FILE);

    #[cfg(unix)]
    {
        // Owner + group/other custody bitmask checks (0o077) via shared fs_guard without chmod.
        let mode_err = Err(TrustAnchorError::CorruptLog(
            "anchor directory must have owner-only permissions (no group or other access)",
        ));
        let owner_err = Err(TrustAnchorError::CorruptLog(
            "anchor directory must be owned by effective uid",
        ));
        assert!(fs_guard::validate_unix_custody_dir_mode_and_owner(0o700, 1000, 1000).is_ok());
        assert!(fs_guard::validate_unix_custody_dir_mode_and_owner(0o600, 1000, 1000).is_ok());
        assert_eq!(
            fs_guard::validate_unix_custody_dir_mode_and_owner(0o750, 1000, 1000),
            mode_err
        );
        assert_eq!(
            fs_guard::validate_unix_custody_dir_mode_and_owner(0o640, 1000, 1000),
            mode_err
        );
        assert_eq!(
            fs_guard::validate_unix_custody_dir_mode_and_owner(0o775, 1000, 1000),
            mode_err
        );
        assert_eq!(
            fs_guard::validate_unix_custody_dir_mode_and_owner(0o664, 1000, 1000),
            mode_err
        );
        assert_eq!(
            fs_guard::validate_unix_custody_dir_mode_and_owner(0o777, 1000, 1000),
            mode_err
        );
        assert_eq!(
            fs_guard::validate_unix_custody_dir_mode_and_owner(0o602, 1000, 1000),
            mode_err
        );
        assert_eq!(
            fs_guard::validate_unix_custody_dir_mode_and_owner(0o600, 1001, 1000),
            owner_err
        );
    }

    // Size limit boundaries for principal policy file.
    munio_trust_anchor::initialize_anchor_dir(dir.path())?;
    let mut exact_max = "a".repeat(usize::try_from(PRINCIPAL_FILE_MAX_BYTES)? - 1);
    exact_max.push('\n');
    write_restricted_file(&binding_path, exact_max.as_bytes())?;
    assert_eq!(
        read_bound_principal(dir.path()),
        Err(ApproverError::CorruptPrincipalBinding(
            "approver principal binding must be a canonical MCJ-1 JSON object"
        ))
    );

    let mut over_one = "a".repeat(usize::try_from(PRINCIPAL_FILE_MAX_BYTES)?);
    over_one.push('\n');
    write_restricted_file(&binding_path, over_one.as_bytes())?;
    assert_eq!(
        read_bound_principal(dir.path()),
        Err(ApproverError::CorruptPrincipalBinding(
            "approver principal binding exceeds maximum byte size"
        ))
    );

    let sample_bound_epoch_key_json = {
        let b = BoundAnchorKey::from_trusted_key(&sample_single_bound_key())?;
        format!(
            "[{{\"key_set_epoch\":1,\"trusted_keys\":[{{\"algorithm\":\"{}\",\"key_id\":\"{}\",\"public_key_sha512\":\"{}\"}}]}}]",
            b.algorithm, b.key_id, b.public_key_sha512
        )
    };
    let sample_bound_gov_key_json = {
        let b = BoundGovernanceKey::from_trusted_key(&sample_single_bound_governance_key())?;
        format!(
            "[{{\"algorithm\":\"{}\",\"key_id\":\"{}\",\"public_key_sha512\":\"{}\"}}]",
            b.algorithm, b.key_id, b.public_key_sha512
        )
    };
    let sample_bound_ckpt_json = sample_bound_checkpoint_policy_json();
    let sample_bound_gov_root_json = {
        let r = sample_bound_governance_trust_root()?;
        format!(
            "{{\"keyset_digest\":\"{}\",\"root_epoch\":{}}}",
            r.keyset_digest.to_hex(),
            r.root_epoch
        )
    };

    // Unknown schema identifier fails closed.
    write_restricted_file(
            &binding_path,
            format!(
                "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-unknown\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
            )
            .as_bytes(),
        )?;
    assert_eq!(
        read_bound_principal(dir.path()),
        Err(ApproverError::CorruptPrincipalBinding(
            "unsupported approver principal binding schema"
        ))
    );

    // Null bound_governance_trust_root with governance_separation_enforced=true fails closed.
    write_restricted_file(
            &binding_path,
            format!(
                "{{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":null,\"excluded_principals\":[\"mgmt:a\",\"mgmt:b\"],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
            )
            .as_bytes(),
        )?;
    assert_eq!(
        read_bound_principal(dir.path()),
        Err(ApproverError::CorruptPrincipalBinding(
            "bound_governance_trust_root must not be null when governance separation is enforced"
        ))
    );

    // Out-of-order excluded_principals fails closed while sorted order succeeds.
    write_restricted_file(
            &binding_path,
            format!(
                "{{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[\"mgmt:b\",\"mgmt:a\"],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
            )
            .as_bytes(),
        )?;
    assert_eq!(
        read_bound_principal(dir.path()),
        Err(ApproverError::CorruptPrincipalBinding(
            "excluded_principals must be strictly sorted in canonical order"
        ))
    );
    write_restricted_file(
            &binding_path,
            format!(
                "{{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[\"mgmt:a\",\"mgmt:b\"],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
            )
            .as_bytes(),
        )?;
    let sorted_loaded = read_bound_principal_policy(dir.path())?;
    assert_eq!(sorted_loaded.excluded_principals().len(), 2);

    // Reject embedded LF/CR, non-object JSON, wrong schema, missing fields, empty bound keys,
    // unexpected top-level bound_anchor_keys, bad profile/suite, and bad excluded/bound lists.
    for bad in [
        String::from("{\"a\":1}\n{\"b\":2}\n"),
        String::from("{\"a\":1}\r\n"),
        String::from("[]\n"),
        format!(
            "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"wrong\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        format!(
            "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":123,\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        format!(
            "{{\"allow_empty_excluded_principals\":\"yes\",\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        format!(
            "{{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        format!(
            "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[\"mgmt:a\"],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        format!(
            "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[],\"governance_separation_enforced\":\"yes\",\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        // Empty or malformed bound_epoch_anchor_keys fails closed.
        format!(
            "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":[],\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        format!(
            "{{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":123,\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[\"mgmt:a\"],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        format!(
            "{{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":[1],\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[\"mgmt:a\"],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        format!(
            "{{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_sha512\":\"bad\"}}]}}],\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[\"mgmt:a\"],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        // Unexpected flat bound_anchor_keys field fails closed.
        format!(
            "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_anchor_keys\":[],\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        // Empty bound_governance_keys with governance_separation_enforced=true fails closed.
        format!(
            "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":[],\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        format!(
            "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":123,\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        format!(
            "{{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":123,\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        format!(
            "{{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[1],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        format!(
            "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"BAD!\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        format!(
            "{{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[\"BAD!\"],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        format!(
            "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[],\"extra\":1,\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        // Invalid or missing profile/suite/profile_epoch/observed_assurance_label/bound_epoch_anchor_keys fail closed.
        format!(
            "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"bad-profile\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        format!(
            "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"bad-suite\"}}\n"
        ),
        format!(
            "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":-1,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        format!(
            "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"observed_assurance_label\":\"bogus\",\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        format!(
            "{{\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\"}}\n"
        ),
        // Non-canonical MCJ-1 formatting (whitespace and unsorted keys) fails closed.
        format!(
            "{{ \"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\" }}\n"
        ),
        format!(
            "{{\"schema\":\"munio-approver-principal-v1\",\"allow_empty_excluded_principals\":true,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        // Duplicate excluded_principals fail closed.
        format!(
            "{{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[\"mgmt:a\",\"mgmt:a\"],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        // Missing required fields fails closed.
        String::from(
            "{\"authority_principal\":\"anchor:a\",\"excluded_principals\":[\"mgmt:a\"],\"schema\":\"munio-approver-principal-v1\"}\n",
        ),
    ] {
        write_restricted_file(&binding_path, bad.as_bytes())?;
        assert!(
            matches!(
                read_bound_principal(dir.path()),
                Err(ApproverError::CorruptPrincipalBinding(_))
            ),
            "expected CorruptPrincipalBinding for payload: {bad:?}"
        );
    }
    // Authority overlapping with excluded_principals in persisted policy fails with PrincipalOverlap.
    write_restricted_file(
            &binding_path,
            format!(
                "{{\"allow_empty_excluded_principals\":false,\"authority_principal\":\"anchor:a\",\"bound_checkpoint_policy\":{sample_bound_ckpt_json},\"bound_epoch_anchor_keys\":{sample_bound_epoch_key_json},\"bound_governance_keys\":{sample_bound_gov_key_json},\"bound_governance_trust_root\":{sample_bound_gov_root_json},\"excluded_principals\":[\"anchor:a\"],\"governance_separation_enforced\":true,\"observed_assurance_label\":null,\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":0,\"schema\":\"munio-approver-principal-v1\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
            )
            .as_bytes(),
        )?;
    assert!(matches!(
        read_bound_principal(dir.path()),
        Err(ApproverError::PrincipalOverlap { .. })
    ));
    // Invalid UTF-8 in principal policy file fails closed with CorruptPrincipalBinding.
    write_restricted_file(&binding_path, &[0xffu8, 0xfe, b'\n'])?;
    assert!(matches!(
        read_bound_principal(dir.path()),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));

    // Remove corrupt file and test no-replace hard-link installation + staging collisions using
    // an isolated counter unaffected by concurrent test threads.
    fs::remove_file(&binding_path)?;
    let proc_id = std::process::id();
    let retry_seq = AtomicU64::new(0);
    for offset in 0..4 {
        let blocker = dir
            .path()
            .join(format!(".approver-principal-tmp-{proc_id}-{offset}"));
        write_restricted_file(&blocker, b"blocker")?;
    }
    let cfg = ApproverPrincipalConfig::new(pid("anchor:retry-01")?, [pid("mgmt:01")?])?
        .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(
            1,
            vec![sample_single_bound_key()],
        )])?
        .with_bound_trusted_governance_keys(&[sample_single_bound_governance_key()])?
        .with_bound_governance_trust_root(sample_bound_governance_trust_root()?)
        .with_bound_crypto_policy(
            CryptoProfile::HybridDefenseInDepth,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
        )
        .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;
    let serialized = serialize_principal_policy(&cfg)?;
    let dir_handle = TrustedDirHandle::open_existing(dir.path())?;
    assert!(install_principal_file_no_replace_with_seq(
        &dir_handle,
        &serialized,
        &retry_seq,
    )?);
    assert_eq!(retry_seq.load(Ordering::Relaxed), 5);
    // Second no-replace install MUST NOT overwrite existing file and returns Ok(false).
    let cfg2 = ApproverPrincipalConfig::new_allowing_empty_exclusions(pid("anchor:retry-02")?)
        .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(
            1,
            vec![sample_single_bound_key()],
        )])?
        .with_bound_trusted_governance_keys(&[sample_single_bound_governance_key()])?
        .with_bound_governance_trust_root(sample_bound_governance_trust_root()?)
        .with_bound_crypto_policy(
            CryptoProfile::HybridDefenseInDepth,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
        )
        .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;
    let serialized2 = serialize_principal_policy(&cfg2)?;
    assert!(!install_principal_file_no_replace(
        &dir_handle,
        &serialized2
    )?);
    assert_eq!(
        read_bound_principal(dir.path())?.as_str(),
        "anchor:retry-01"
    );

    // Missing parent fails closed when opening directory handle.
    let missing_root = dir.path().join("missing-parent");
    assert!(TrustedDirHandle::open_existing(&missing_root).is_err());

    // Trust config parser edge cases + hex decoder.
    assert_eq!(decode_hex_bytes("00a1ff")?, vec![0x00, 0xa1, 0xff]);
    assert!(decode_hex_bytes("").is_err());
    assert!(decode_hex_bytes("abc").is_err());
    assert!(decode_hex_bytes("AABB").is_err());
    assert!(decode_hex_bytes("zz").is_err());

    let cfg_file = dir.path().join("tc.json");
    let ed_aa = test_pk_hex("ed25519", 0xaa);
    let ed_bb = test_pk_hex("ed25519", 0xbb);
    let ed_cc = test_pk_hex("ed25519", 0xcc);
    let ed_dd = test_pk_hex("ed25519", 0xdd);
    let ep_aa = format!(
        "[{{\"key_set_epoch\":1,\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"{ed_aa}\"}}]}}]"
    );
    // Empty governance_keys parses at load_trust_config (enforcement is bound to the
    // principal's persisted governance_separation_enforced flag in validate_trust_config_keys).
    write_restricted_file(
            &cfg_file,
            format!(
                "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":{ep_aa},\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
            )
            .as_bytes(),
        )?;
    let parsed_empty_gov = load_trust_config(&cfg_file)?;
    assert!(parsed_empty_gov.governance_keys.is_empty());
    assert_eq!(parsed_empty_gov.profile_epoch, 0);
    assert_eq!(parsed_empty_gov.observed_assurance_label, None);
    assert_eq!(parsed_empty_gov.governance_trust_root_binding, None);
    assert_eq!(
        parsed_empty_gov.checkpoint_policy,
        sample_bound_checkpoint_policy()
    );
    assert_eq!(parsed_empty_gov.epoch_trusted_keys.len(), 1);
    assert_eq!(parsed_empty_gov.epoch_trusted_keys[0].trusted_keys.len(), 1);
    // Untrusted JSON `allow_empty_governance_keys` field is rejected (unknown field).
    for raw_opt in ["true", "false"] {
        write_restricted_file(
                &cfg_file,
                format!(
                    "{{\"allow_empty_governance_keys\":{raw_opt},\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":{ep_aa},\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
                )
                .as_bytes(),
            )?;
        assert!(matches!(
            load_trust_config(&cfg_file),
            Err(ApproverError::InvalidTrustConfig(_))
        ));
    }

    for bad_tc in [
        String::from("not-json\n"),
        String::from("[]\n"),
        // Unexpected top-level trusted_keys field is rejected.
        format!(
            "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":{ep_aa},\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"{ed_aa}\"}}]}}\n"
        ),
        // Missing required checkpoint policy fields fails closed.
        format!(
            "{{\"epoch_trusted_keys\":{ep_aa},\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        format!(
            "{{\"checkpoint_role_id\":0,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":{ep_aa},\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        format!(
            "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":0,\"epoch_trusted_keys\":{ep_aa},\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        format!(
            "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":{ep_aa},\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":2,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        // Missing trailing LF, CRLF, embedded LF, multiple trailing LFs.
        format!(
            "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":{ep_aa},\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"{ed_bb}\"}}],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}"
        ),
        format!(
            "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":{ep_aa},\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"{ed_bb}\"}}],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\r\n"
        ),
        format!(
            "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":{ep_aa},\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"{ed_bb}\"}}],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n\n"
        ),
        format!(
            "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":{ep_aa},\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\n\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        // Missing governance_keys fails closed.
        format!(
            "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":{ep_aa},\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        // Missing epoch_trusted_keys fails closed.
        String::from(
            "{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}\n",
        ),
        // Unexpected allow_empty_governance_keys fails closed.
        format!(
            "{{\"allow_empty_governance_keys\":\"yes\",\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":{ep_aa},\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        String::from(
            "{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[],\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":123,\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}\n",
        ),
        String::from(
            "{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[],\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"bad\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}\n",
        ),
        String::from(
            "{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[],\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":123}\n",
        ),
        String::from(
            "{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[],\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"bad\"}\n",
        ),
        String::from(
            "{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":123,\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}\n",
        ),
        String::from(
            "{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[],\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}\n",
        ),
        String::from(
            "{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{\"key_set_epoch\":1,\"trusted_keys\":[1]}],\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}\n",
        ),
        String::from(
            "{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{\"key_set_epoch\":1,\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"k\"}]}],\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}\n",
        ),
        format!(
            "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{{\"algorithm\":1,\"key_id\":\"k\",\"public_key_hex\":\"{ed_aa}\"}}]}}],\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        format!(
            "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":1,\"public_key_hex\":\"{ed_aa}\"}}]}}],\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        String::from(
            "{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{\"key_set_epoch\":1,\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":1}]}],\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}\n",
        ),
        format!(
            "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{{\"algorithm\":\"\",\"key_id\":\"k\",\"public_key_hex\":\"{ed_aa}\"}}]}}],\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        format!(
            "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"\",\"public_key_hex\":\"{ed_aa}\"}}]}}],\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        format!(
            "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":{ep_aa},\"governance_keys\":123,\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        format!(
            "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":{ep_aa},\"extra\":1,\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"{ed_bb}\"}}],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        // Non-canonical MCJ-1 formatting (spaces / unsorted keys) fails closed.
        format!(
            "{{ \"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":{ep_aa},\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"{ed_bb}\"}}],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\" }}\n"
        ),
        format!(
            "{{\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":{ep_aa},\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"{ed_bb}\"}}],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\"}}\n"
        ),
        // Duplicate trusted_keys within an epoch and duplicate governance_keys fail closed.
        format!(
            "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"{ed_aa}\"}},{{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"{ed_cc}\"}}]}}],\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"{ed_bb}\"}}],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        format!(
            "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":{ep_aa},\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"{ed_bb}\"}},{{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"{ed_dd}\"}}],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        ),
        // Wrong public key length for ed25519 fails closed.
        String::from(
            "{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{\"key_set_epoch\":1,\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"aa\"}]}],\"governance_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"bb\"}],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}\n",
        ),
    ] {
        write_restricted_file(&cfg_file, bad_tc.as_bytes())?;
        assert!(
            matches!(
                load_trust_config(&cfg_file),
                Err(ApproverError::InvalidTrustConfig(_))
            ),
            "expected InvalidTrustConfig for trust config: {bad_tc:?}"
        );
    }
    // Oversized and non-UTF-8 trust config files fail closed.
    write_restricted_file(
        &cfg_file,
        &vec![b'a'; usize::try_from(TRUST_CONFIG_MAX_BYTES)? + 1],
    )?;
    assert!(matches!(
        load_trust_config(&cfg_file),
        Err(ApproverError::InvalidTrustConfig(_))
    ));
    write_restricted_file(&cfg_file, &[0xffu8, 0xfe])?;
    assert!(matches!(
        load_trust_config(&cfg_file),
        Err(ApproverError::InvalidTrustConfig(_))
    ));
    assert!(matches!(
        load_trust_config(&dir.path().join("missing-tc.json")),
        Err(ApproverError::InvalidTrustConfig(_))
    ));

    Ok(())
}

#[cfg(unix)]
#[test]
fn cli_handles_non_utf8_os_args_without_panicking() -> TestResult {
    use std::os::unix::ffi::OsStringExt as _;

    let dir = TempDir::new("non-utf8-cli")?;
    let trust_cfg_path = dir.path().join("trust.json");
    write_restricted_file(&trust_cfg_path, sample_trust_config_json().as_bytes())?;
    // Non-UTF-8 path for --anchor-dir is accepted cleanly!
    let mut raw_name = b"anchor-".to_vec();
    raw_name.push(0xff);
    let non_utf8_dir = dir.path().join(OsString::from_vec(raw_name));
    let args = vec![
        OsString::from("anchor"),
        OsString::from("init"),
        OsString::from("--anchor-dir"),
        non_utf8_dir.as_os_str().to_os_string(),
        OsString::from("--principal"),
        OsString::from("anchor:non-utf8-path"),
        OsString::from("--allow-no-excluded-principals"),
        OsString::from("--trust-config"),
        trust_cfg_path.as_os_str().to_os_string(),
    ];
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_os_with_context(&args, None, &mut out, &mut err);
    let err_text = String::from_utf8_lossy(&err);
    // Parser MUST accept OS-native non-UTF-8 paths without UTF-8 rejection or panic.
    assert!(
        !err_text.contains("non-UTF-8"),
        "CLI parser unexpectedly rejected OS-native path: {err_text}"
    );
    #[cfg(target_os = "linux")]
    {
        assert_eq!(code, MunioExitCode::Ok, "stderr: {err_text}");
        assert_eq!(
            read_bound_principal(&non_utf8_dir)?.as_str(),
            "anchor:non-utf8-path"
        );
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Some filesystems (e.g., macOS APFS) reject non-UTF-8 directory creation with EILSEQ;
        // either Ok or an OS-level IO failure is valid, but never UsageError.
        assert_ne!(code, MunioExitCode::UsageError, "stderr: {err_text}");
    }

    // Non-UTF-8 commands, flags, and text-valued options fail cleanly with UsageError.
    let bad = OsString::from_vec(vec![b'b', b'a', b'd', 0xfe]);
    for bad_args in [
        vec![bad.clone()],
        vec![OsString::from("version"), bad.clone()],
        vec![OsString::from("version"), OsString::from("-o"), bad.clone()],
        vec![OsString::from("anchor"), bad.clone()],
        vec![
            OsString::from("anchor"),
            OsString::from("init"),
            bad.clone(),
        ],
        vec![
            OsString::from("anchor"),
            OsString::from("init"),
            OsString::from("--principal"),
            bad.clone(),
        ],
        vec![
            OsString::from("anchor"),
            OsString::from("init"),
            OsString::from("--exclude-principal"),
            bad.clone(),
        ],
        vec![
            OsString::from("anchor"),
            OsString::from("init"),
            OsString::from("-o"),
            bad.clone(),
        ],
        vec![
            OsString::from("anchor"),
            OsString::from("status"),
            bad.clone(),
        ],
        vec![
            OsString::from("anchor"),
            OsString::from("status"),
            OsString::from("--tenant"),
            bad.clone(),
        ],
        vec![
            OsString::from("anchor"),
            OsString::from("status"),
            OsString::from("--max-log-bytes"),
            bad.clone(),
        ],
        vec![
            OsString::from("anchor"),
            OsString::from("status"),
            OsString::from("-o"),
            bad.clone(),
        ],
        vec![
            OsString::from("anchor"),
            OsString::from("inspect-log"),
            bad.clone(),
        ],
        vec![
            OsString::from("anchor"),
            OsString::from("inspect-log"),
            OsString::from("--tenant"),
            bad.clone(),
        ],
        vec![
            OsString::from("anchor"),
            OsString::from("inspect-log"),
            OsString::from("--max-log-bytes"),
            bad.clone(),
        ],
        vec![
            OsString::from("anchor"),
            OsString::from("inspect-log"),
            OsString::from("-o"),
            bad.clone(),
        ],
    ] {
        out.clear();
        err.clear();
        assert_eq!(
            run_os_with_context(&bad_args, None, &mut out, &mut err),
            MunioExitCode::UsageError
        );
        assert!(String::from_utf8_lossy(&err).contains("non-UTF-8"));
    }
    for bad_args in [
        vec![
            OsString::from("anchor"),
            OsString::from("verify-log"),
            bad.clone(),
        ],
        vec![
            OsString::from("anchor"),
            OsString::from("verify-log"),
            OsString::from("--tenant"),
            bad.clone(),
        ],
        vec![
            OsString::from("anchor"),
            OsString::from("verify-log"),
            OsString::from("--max-log-bytes"),
            bad.clone(),
        ],
        vec![
            OsString::from("anchor"),
            OsString::from("verify-log"),
            OsString::from("-o"),
            bad,
        ],
    ] {
        out.clear();
        err.clear();
        assert_eq!(
            run_os_with_default_verifier(&bad_args, &AlwaysAcceptVerifier, &mut out, &mut err),
            MunioExitCode::UsageError
        );
        assert!(String::from_utf8_lossy(&err).contains("non-UTF-8"));
    }
    // Non-UTF-8 path value starting with '-' must still be rejected as a missing flag value.
    let dash_non_utf8 = OsString::from_vec(vec![b'-', b'f', 0xff]);
    out.clear();
    err.clear();
    assert_eq!(
        run_os_with_context(
            &[
                OsString::from("anchor"),
                OsString::from("status"),
                OsString::from("--anchor-dir"),
                dash_non_utf8,
            ],
            None,
            &mut out,
            &mut err,
        ),
        MunioExitCode::UsageError
    );
    assert!(String::from_utf8_lossy(&err).contains("missing value for --anchor-dir"));

    // Invalid --max-log-bytes (0) fails cleanly with UsageError across all three subcommands.
    for sub in ["status", "inspect-log"] {
        out.clear();
        err.clear();
        let args = vec![
            OsString::from("anchor"),
            OsString::from(sub),
            OsString::from("--max-log-bytes"),
            OsString::from("0"),
        ];
        assert_eq!(
            run_os_with_context(&args, None, &mut out, &mut err),
            MunioExitCode::UsageError
        );
        assert!(String::from_utf8_lossy(&err).contains("invalid --max-log-bytes"));
    }
    out.clear();
    err.clear();
    assert_eq!(
        run_os_with_default_verifier(
            &[
                OsString::from("anchor"),
                OsString::from("verify-log"),
                OsString::from("--max-log-bytes"),
                OsString::from("0"),
            ],
            &AlwaysAcceptVerifier,
            &mut out,
            &mut err,
        ),
        MunioExitCode::UsageError
    );
    assert!(String::from_utf8_lossy(&err).contains("invalid --max-log-bytes"));
    Ok(())
}

#[test]
fn principal_and_trust_config_exact_size_and_parsing_boundaries() -> TestResult {
    // Exact parse_max_log_bytes boundaries: 0, +1, MAX_LOG_BYTES_CEILING + 1, and u64::MAX
    // fail closed; 1 and MAX_LOG_BYTES_CEILING succeed.
    let mut out = Vec::new();
    let mut err = Vec::new();
    let over_ceiling = (MAX_LOG_BYTES_CEILING + 1).to_string();
    for bad_max in ["0", "+1", over_ceiling.as_str(), "18446744073709551615"] {
        out.clear();
        err.clear();
        assert_eq!(
            parse_max_log_bytes(bad_max, OutputFormat::Text, &mut out, &mut err),
            Err(MunioExitCode::UsageError)
        );
        assert!(String::from_utf8_lossy(&err).contains("invalid --max-log-bytes"));
        assert!(out.is_empty());

        out.clear();
        err.clear();
        assert_eq!(
            parse_max_log_bytes(bad_max, OutputFormat::Json, &mut out, &mut err),
            Err(MunioExitCode::UsageError)
        );
        let json_out = String::from_utf8_lossy(&out);
        assert!(json_out.contains("\"status\":\"error\""));
        assert!(json_out.contains("invalid --max-log-bytes"));
        assert!(err.is_empty());
    }
    out.clear();
    err.clear();
    assert_eq!(
        parse_max_log_bytes("1", OutputFormat::Text, &mut out, &mut err),
        Ok(1)
    );
    let at_ceiling = MAX_LOG_BYTES_CEILING.to_string();
    assert_eq!(
        parse_max_log_bytes(&at_ceiling, OutputFormat::Text, &mut out, &mut err),
        Ok(MAX_LOG_BYTES_CEILING)
    );

    // parse_principal_policy single-line checks: embedded LF-only and CR-only must both return
    // the exact single-line error.
    assert_eq!(
        parse_principal_policy("{\"a\":1}\n{\"b\":2}\n"),
        Err(ApproverError::CorruptPrincipalBinding(
            "approver principal binding must be a single LF-terminated line"
        ))
    );
    assert_eq!(
        parse_principal_policy("{\"a\":1}\r\n"),
        Err(ApproverError::CorruptPrincipalBinding(
            "approver principal binding must be a single LF-terminated line"
        ))
    );

    // serialize_principal_policy exact 16_384-byte limit (+0 succeeds, +1 fails).
    let base_auth = PrincipalId::parse("anchor:exact-limit")?;
    let bound_epoch_keys = [EpochTrustedKeys::new(1, vec![sample_single_bound_key()])];
    let bound_gov_key = [sample_single_bound_governance_key()];
    let bound_gov_root = sample_bound_governance_trust_root()?;
    let mut excluded = Vec::new();
    let mut idx = 0usize;
    let mut prev_len = 0usize;
    loop {
        assert!(
            idx < 1000,
            "serialize_principal_policy must grow with excluded_principals"
        );
        let raw_p = format!("repo:pad-{idx:04}-xxxxxxxxxxxxxxxxxxxx");
        let p = PrincipalId::parse(&raw_p)?;
        let mut next = excluded.clone();
        next.push(p.clone());
        let candidate = ApproverPrincipalConfig::new(base_auth.clone(), next)?
            .with_bound_epoch_trusted_keys(&bound_epoch_keys)?
            .with_bound_trusted_governance_keys(&bound_gov_key)?
            .with_bound_governance_trust_root(bound_gov_root)
            .with_bound_crypto_policy(
                CryptoProfile::HybridDefenseInDepth,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            )
            .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;
        let len = serialize_principal_policy(&candidate)?.len();
        assert!(
            len > prev_len,
            "serialize_principal_policy output length must increase monotonically"
        );
        prev_len = len;
        if len + 45 > usize::try_from(PRINCIPAL_FILE_MAX_BYTES).unwrap_or(0) {
            break;
        }
        excluded.push(p);
        idx += 1;
    }
    let mut current = ApproverPrincipalConfig::new(base_auth.clone(), excluded.clone())?
        .with_bound_epoch_trusted_keys(&bound_epoch_keys)?
        .with_bound_trusted_governance_keys(&bound_gov_key)?
        .with_bound_governance_trust_root(bound_gov_root)
        .with_bound_crypto_policy(
            CryptoProfile::HybridDefenseInDepth,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
        )
        .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;
    let current_len = serialize_principal_policy(&current)?.len();
    let target_len = usize::try_from(PRINCIPAL_FILE_MAX_BYTES).unwrap_or(0);
    // Each additional entry in `"excluded_principals":[...]` adds `,"<str>"` = 3 + str.len().
    let remaining = target_len - current_len;
    let last_len = remaining - 3;
    let last_prefix = "repo:z-";
    let last_str = format!("{last_prefix}{}", "a".repeat(last_len - last_prefix.len()));
    excluded.push(PrincipalId::parse(&last_str)?);
    current = ApproverPrincipalConfig::new(base_auth.clone(), excluded.clone())?
        .with_bound_epoch_trusted_keys(&bound_epoch_keys)?
        .with_bound_trusted_governance_keys(&bound_gov_key)?
        .with_bound_governance_trust_root(bound_gov_root)
        .with_bound_crypto_policy(
            CryptoProfile::HybridDefenseInDepth,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
        )
        .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;
    let exact_bytes = serialize_principal_policy(&current)?;
    assert_eq!(exact_bytes.len(), target_len);

    // One extra byte exceeds PRINCIPAL_FILE_MAX_BYTES.
    let mut over_excluded = excluded;
    if let Some(last) = over_excluded.pop() {
        let longer = format!("{}b", last.as_str());
        over_excluded.push(PrincipalId::parse(&longer)?);
    }
    let over_cfg = ApproverPrincipalConfig::new(base_auth, over_excluded)?
        .with_bound_epoch_trusted_keys(&bound_epoch_keys)?
        .with_bound_trusted_governance_keys(&bound_gov_key)?
        .with_bound_governance_trust_root(bound_gov_root)
        .with_bound_crypto_policy(
            CryptoProfile::HybridDefenseInDepth,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
        )
        .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;
    assert_eq!(
        serialize_principal_policy(&over_cfg),
        Err(ApproverError::InvalidTrustConfig(
            "approver principal binding exceeds maximum byte size"
        ))
    );

    // load_trust_config exact 65_536-byte limit (+0 succeeds, +1 fails).
    #[cfg(unix)]
    {
        let dir = TempDir::new("trust-cfg-exact")?;
        let ed_01 = test_pk_hex("ed25519", 0x01);
        let prefix = "{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{\"key_set_epoch\":1,\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"";
        let suffix = format!(
            "\",\"public_key_hex\":\"{ed_01}\"}}]}}],\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"gov-0\",\"public_key_hex\":\"{ed_01}\"}}],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        );
        let tc_target = usize::try_from(TRUST_CONFIG_MAX_BYTES).unwrap_or(0);
        let key_id_len = tc_target - prefix.len() - suffix.len();
        let exact_tc = format!("{prefix}{}{suffix}", "k".repeat(key_id_len));
        assert_eq!(exact_tc.len(), tc_target);
        let exact_path = dir.path().join("exact-tc.json");
        write_restricted_file(&exact_path, exact_tc.as_bytes())?;
        assert!(load_trust_config(&exact_path).is_ok());

        let over_tc = format!("{prefix}{}{suffix}", "k".repeat(key_id_len + 1));
        assert_eq!(over_tc.len(), tc_target + 1);
        let over_path = dir.path().join("over-tc.json");
        write_restricted_file(&over_path, over_tc.as_bytes())?;
        assert_eq!(
            load_trust_config(&over_path).err(),
            Some(ApproverError::InvalidTrustConfig(
                "trust config file exceeds maximum byte size"
            ))
        );
    }
    Ok(())
}

#[cfg(unix)]
struct FailingWriter {
    fail_after_bytes: usize,
    written: usize,
    fail_on_flush: bool,
}

#[cfg(unix)]
impl FailingWriter {
    const fn always_fail_write() -> Self {
        Self {
            fail_after_bytes: 0,
            written: 0,
            fail_on_flush: false,
        }
    }

    const fn fail_after(limit: usize) -> Self {
        Self {
            fail_after_bytes: limit,
            written: 0,
            fail_on_flush: false,
        }
    }

    const fn fail_on_flush() -> Self {
        Self {
            fail_after_bytes: usize::MAX,
            written: 0,
            fail_on_flush: true,
        }
    }
}

#[cfg(unix)]
impl Write for FailingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.written >= self.fail_after_bytes {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"));
        }
        let remaining = self.fail_after_bytes - self.written;
        let n = buf.len().min(remaining);
        self.written += n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.fail_on_flush {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "flush failed"));
        }
        Ok(())
    }
}

struct AlwaysAcceptVerifier;

impl SignatureVerifier for AlwaysAcceptVerifier {
    fn verify_component(
        &self,
        _algorithm: &str,
        _public_key: &[u8],
        _message: &[u8],
        _context: Option<&[u8]>,
        _signature: &[u8],
    ) -> bool {
        true
    }
}

#[cfg(unix)]
struct AlwaysAcceptSigner;

#[cfg(unix)]
impl SignatureSigner for AlwaysAcceptSigner {
    fn sign_component(
        &self,
        _algorithm: &str,
        _secret_key: &[u8],
        _message: &[u8],
        _context: Option<&[u8]>,
    ) -> Result<Vec<u8>, munio_custody::sign::CustodySignError> {
        Ok(vec![0xabu8; 64])
    }
}

#[cfg(unix)]
#[test]
fn cli_propagates_stdout_write_and_flush_failures_and_rejects_duplicate_flags() -> TestResult {
    let dir = TempDir::new("approver-stdout-dup")?;
    let anchor_dir = dir.path().join("anchor");
    let anchor_str = anchor_dir.to_string_lossy().into_owned();
    let full_suite_tc = dir.path().join("trust-full.json");
    write_restricted_file(&full_suite_tc, sample_trust_config_json().as_bytes())?;
    let trust_str = full_suite_tc.to_string_lossy().into_owned();
    let tenant = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";

    // Empty invocation prints usage to stderr and exits with UsageError (exit code 2).
    let (code, out, err) = run_cli(&[]);
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(out.is_empty());
    assert!(err.contains("munio-approve"));
    assert!(err.contains("library integration"));

    // Failing stdout write, partial write, and flush failure must return GeneralError.
    for args in [
        vec!["help"],
        vec!["version"],
        vec!["version", "-o", "json"],
        vec!["unknown-cmd", "-o", "json"],
    ] {
        let owned: Vec<String> = args.into_iter().map(String::from).collect();
        for mut writer in [
            FailingWriter::always_fail_write(),
            FailingWriter::fail_after(4),
            FailingWriter::fail_on_flush(),
        ] {
            let os_args: Vec<OsString> = owned.iter().map(OsString::from).collect();
            let mut err = Vec::new();
            assert_eq!(
                run_os_with_context(&os_args, None, &mut writer, &mut err),
                MunioExitCode::GeneralError
            );
            assert!(String::from_utf8_lossy(&err).contains("failed to write output"));
        }
    }

    // `anchor init` with failing stdout returns GeneralError WITHOUT rolling back persisted binding.
    let init_args: Vec<String> = vec![
        "anchor",
        "init",
        "--anchor-dir",
        &anchor_str,
        "--principal",
        "anchor:stdout-fail",
        "--exclude-principal",
        "mgmt:one",
        "--exclude-principal",
        "mgmt:two",
        "--trust-config",
        &trust_str,
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let init_os_args: Vec<OsString> = init_args.iter().map(OsString::from).collect();
    let mut fail_out = FailingWriter::fail_on_flush();
    let mut err = Vec::new();
    assert_eq!(
        run_os_with_context(&init_os_args, None, &mut fail_out, &mut err),
        MunioExitCode::GeneralError
    );
    let init_fail_err = String::from_utf8_lossy(&err);
    assert!(init_fail_err.contains("reason=committed_output_failed"));
    assert!(init_fail_err.contains("action=anchor_init_committed"));
    assert!(init_fail_err.contains("principal=anchor:stdout-fail"));
    // Persisted state remains intact despite stdout failure!
    let persisted = read_bound_principal_policy(&anchor_dir)?;
    assert_eq!(
        persisted.authority_principal().as_str(),
        "anchor:stdout-fail"
    );
    assert_eq!(persisted.excluded_principals().len(), 2);
    assert_eq!(persisted.bound_epoch_anchor_keys().len(), 1);
    assert_eq!(
        persisted
            .bound_epoch_anchor_keys()
            .get(&1)
            .map(BTreeSet::len),
        Some(3)
    );

    // Test failing stdout across init, status, and inspect-log (missing JSON error).
    for args in [
        vec![
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "anchor:stdout-fail",
            "--exclude-principal",
            "mgmt:one",
            "--exclude-principal",
            "mgmt:two",
            "--trust-config",
            &trust_str,
            "-o",
            "json",
        ],
        vec!["anchor", "status", "--anchor-dir", &anchor_str],
        vec![
            "anchor",
            "status",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
        ],
        vec![
            "anchor",
            "status",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
            "-o",
            "json",
        ],
        vec![
            "anchor",
            "inspect-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
            "-o",
            "json",
        ],
    ] {
        let owned: Vec<String> = args.into_iter().map(String::from).collect();
        let os_args: Vec<OsString> = owned.iter().map(OsString::from).collect();
        let mut fail_write = FailingWriter::always_fail_write();
        let mut err_buf = Vec::new();
        assert_eq!(
            run_os_with_context(&os_args, None, &mut fail_write, &mut err_buf),
            MunioExitCode::GeneralError,
            "expected GeneralError for args {owned:?}"
        );
        let mut fail_flush = FailingWriter::fail_on_flush();
        err_buf.clear();
        assert_eq!(
            run_os_with_context(&os_args, None, &mut fail_flush, &mut err_buf),
            MunioExitCode::GeneralError,
            "expected flush GeneralError for args {owned:?}"
        );
    }
    // Test failing stdout on verifier-enabled `verify-log` (missing tenant log JSON error).
    let verify_missing_json: Vec<OsString> = vec![
        OsString::from("anchor"),
        OsString::from("verify-log"),
        OsString::from("--anchor-dir"),
        OsString::from(&anchor_str),
        OsString::from("--tenant"),
        OsString::from(tenant),
        OsString::from("--trust-config"),
        OsString::from(&trust_str),
        OsString::from("--no-rollback-check"),
        OsString::from("-o"),
        OsString::from("json"),
    ];
    let mut fail_write = FailingWriter::always_fail_write();
    let mut err_buf = Vec::new();
    assert_eq!(
        run_os_with_default_verifier(
            &verify_missing_json,
            &AlwaysAcceptVerifier,
            &mut fail_write,
            &mut err_buf,
        ),
        MunioExitCode::GeneralError
    );
    let mut fail_flush = FailingWriter::fail_on_flush();
    err_buf.clear();
    assert_eq!(
        run_os_with_default_verifier(
            &verify_missing_json,
            &AlwaysAcceptVerifier,
            &mut fail_flush,
            &mut err_buf,
        ),
        MunioExitCode::GeneralError
    );

    // `status --tenant` fails on second stdout line when first line fits.
    let status_args: Vec<String> = vec![
        "anchor",
        "status",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        tenant,
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let first_line_len =
            "principal=anchor:stdout-fail allow_empty_excluded_principals=false governance_separation_enforced=true bound_anchor_epochs=1\n"
                .len();
    let status_os_args: Vec<OsString> = status_args.iter().map(OsString::from).collect();
    let mut partial = FailingWriter::fail_after(first_line_len);
    let mut err_buf = Vec::new();
    assert_eq!(
        run_os_with_context(&status_os_args, None, &mut partial, &mut err_buf),
        MunioExitCode::GeneralError
    );

    // `verify-log` with verifier active fails closed on an absent or empty tenant log, and
    // propagates stdout failures on both text & json once a signed checkpoint exists.
    let full_suite_str = trust_str.clone();
    let verify_absent_args = vec![
        OsString::from("anchor"),
        OsString::from("verify-log"),
        OsString::from("--anchor-dir"),
        OsString::from(&anchor_str),
        OsString::from("--tenant"),
        OsString::from(tenant),
        OsString::from("--trust-config"),
        OsString::from(&full_suite_str),
        OsString::from("--no-rollback-check"),
    ];
    let mut ok_out = Vec::new();
    let mut absent_err = Vec::new();
    assert_eq!(
        run_os_with_default_verifier(
            &verify_absent_args,
            &AlwaysAcceptVerifier,
            &mut ok_out,
            &mut absent_err,
        ),
        MunioExitCode::ValidationError
    );
    // Empty (0-byte) tenant log file also fails closed with ValidationError.
    let empty_log_path = anchor_dir
        .join("tenants")
        .join(format!("{tenant}.anchor.log"));
    write_restricted_file(&empty_log_path, b"")?;
    ok_out.clear();
    absent_err.clear();
    assert_eq!(
        run_os_with_default_verifier(
            &verify_absent_args,
            &AlwaysAcceptVerifier,
            &mut ok_out,
            &mut absent_err,
        ),
        MunioExitCode::ValidationError
    );
    fs::remove_file(&empty_log_path)?;

    // Append 1 signed checkpoint so inspect-log & verify-log reach the output emission path.
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let signing_keys: Vec<munio_custody::sign::SigningComponentKey> = suite
        .component_algorithms()
        .iter()
        .enumerate()
        .map(|(idx, &alg)| munio_custody::sign::SigningComponentKey {
            algorithm: String::from(alg),
            key_id: format!("anc-{idx}"),
            secret_key: munio_custody::secret::SecretVec::new(vec![0x11u8; 32]),
        })
        .collect();
    let trusted_keys = sample_full_suite_bound_keys();
    let auth_hw_dir = dir.path().join("authority-hw");
    let hw_store = std::sync::Arc::new(FileTenantHighWaterStore::create(&auth_hw_dir)?);
    let authority_cfg = AnchorAuthorityConfig::new(suite, signing_keys)
        .with_high_water_store(hw_store)
        .with_excluded_governance_keys(vec![TrustedComponentKey {
            algorithm: String::from("ed25519"),
            key_id: String::from("gov-0"),
            public_key: test_pk_bytes("ed25519", 0x00),
        }])
        .with_tail_authenticator(
            munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, trusted_keys)],
                std::sync::Arc::new(AlwaysAcceptVerifier),
            )
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
        );
    let mut authority = FileAnchorAuthority::open(&anchor_dir, authority_cfg, AlwaysAcceptSigner)?;
    let tenant_id = TenantId::parse(tenant)?;
    let record = munio_trust_anchor::AnchoredFloorRecord {
        tenant_id,
        trust_root_id: 1,
        role_id: 1,
        sequence: 1,
        floors: munio_kernel::trust::FloorVector {
            trust_floor: 1,
            revocation_epoch: 1,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 1,
        state_digest: munio_contracts::digest::Sha512Digest::from_bytes([0x22; 64]),
        prev_checkpoint_digest: munio_trust_anchor::GENESIS_PREV_DIGEST,
    };
    let _ = authority.append_checkpoint(record)?;

    // Present log: inspect-log succeeds and propagates stdout failures in both text & json.
    for fmt_flag in ["text", "json"] {
        let inspect_args: Vec<String> = vec![
            "anchor",
            "inspect-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
            "-o",
            fmt_flag,
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let inspect_os_args: Vec<OsString> = inspect_args.iter().map(OsString::from).collect();
        let mut fail_out = FailingWriter::always_fail_write();
        let mut err_buf = Vec::new();
        assert_eq!(
            run_os_with_context(&inspect_os_args, None, &mut fail_out, &mut err_buf),
            MunioExitCode::GeneralError
        );
    }

    for fmt_flag in ["text", "json"] {
        let os_args = vec![
            OsString::from("anchor"),
            OsString::from("verify-log"),
            OsString::from("--anchor-dir"),
            OsString::from(&anchor_str),
            OsString::from("--tenant"),
            OsString::from(tenant),
            OsString::from("--trust-config"),
            OsString::from(&full_suite_str),
            OsString::from("--no-rollback-check"),
            OsString::from("-o"),
            OsString::from(fmt_flag),
        ];
        let mut fail_out = FailingWriter::always_fail_write();
        let mut err_buf = Vec::new();
        assert_eq!(
            run_os_with_default_verifier(
                &os_args,
                &AlwaysAcceptVerifier,
                &mut fail_out,
                &mut err_buf
            ),
            MunioExitCode::GeneralError
        );
    }

    // Duplicate single-value flags must fail with UsageError across every subcommand.
    for dup_args in [
        vec!["version", "-o", "text", "--output", "json"],
        vec![
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "anchor:a",
        ],
        vec![
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "anchor:a",
            "--principal",
            "anchor:b",
        ],
        vec![
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "anchor:a",
            "-o",
            "text",
            "-o",
            "json",
        ],
        vec![
            "anchor",
            "status",
            "--anchor-dir",
            &anchor_str,
            "--anchor-dir",
            &anchor_str,
        ],
        vec![
            "anchor",
            "status",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
            "--tenant",
            tenant,
        ],
        vec![
            "anchor",
            "status",
            "--anchor-dir",
            &anchor_str,
            "--max-log-bytes",
            "64",
            "--max-log-bytes",
            "128",
        ],
        vec![
            "anchor",
            "status",
            "--anchor-dir",
            &anchor_str,
            "-o",
            "text",
            "--output",
            "json",
        ],
        vec![
            "anchor",
            "inspect-log",
            "--anchor-dir",
            &anchor_str,
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
        ],
        vec![
            "anchor",
            "inspect-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
            "--tenant",
            tenant,
        ],
        vec![
            "anchor",
            "inspect-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
            "--max-log-bytes",
            "64",
            "--max-log-bytes",
            "128",
        ],
        vec![
            "anchor",
            "inspect-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
            "-o",
            "text",
            "-o",
            "json",
        ],
    ] {
        let (code, _, err_str) = run_cli(&dup_args);
        assert_eq!(
            code,
            MunioExitCode::UsageError,
            "expected UsageError for duplicate flag in {dup_args:?}"
        );
        assert!(
            err_str.contains("duplicate"),
            "expected duplicate flag message in {err_str:?}"
        );
    }
    for dup_args in [
        vec![
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
            "--trust-config",
            &trust_str,
        ],
        vec![
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
            "--tenant",
            tenant,
            "--trust-config",
            &trust_str,
        ],
        vec![
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
            "--trust-config",
            &trust_str,
            "--trust-config",
            &trust_str,
        ],
        vec![
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
            "--trust-config",
            &trust_str,
            "--max-log-bytes",
            "64",
            "--max-log-bytes",
            "128",
        ],
        vec![
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
            "--trust-config",
            &trust_str,
            "-o",
            "text",
            "-o",
            "json",
        ],
    ] {
        let (code, _, err_str) = run_cli_with_default_verifier(&dup_args);
        assert_eq!(
            code,
            MunioExitCode::UsageError,
            "expected UsageError for duplicate flag in {dup_args:?}"
        );
        assert!(
            err_str.contains("duplicate"),
            "expected duplicate flag message in {err_str:?}"
        );
    }

    // Fallible integer conversion enforces MCJ-1 safe integer bounds and honors JSON error mode.
    let mut int_out = Vec::new();
    let mut int_err = Vec::new();
    assert_eq!(
        json_non_negative_int(
            42u64,
            "entries",
            OutputFormat::Text,
            &mut int_out,
            &mut int_err
        ),
        Ok(JsonValue::Int(42))
    );
    assert_eq!(
        json_non_negative_int(
            MCJ1_MAX_SAFE_INT,
            "entries",
            OutputFormat::Json,
            &mut int_out,
            &mut int_err
        ),
        Ok(JsonValue::Int(MCJ1_MAX_SAFE_INT))
    );
    let over_safe = u64::try_from(MCJ1_MAX_SAFE_INT).unwrap_or(0) + 1;
    assert_eq!(
        json_non_negative_int(
            over_safe,
            "entries",
            OutputFormat::Json,
            &mut int_out,
            &mut int_err
        ),
        Err(MunioExitCode::GeneralError)
    );
    let json_int_err = String::from_utf8_lossy(&int_out);
    assert!(json_int_err.contains("\"status\":\"error\""));
    assert!(json_int_err.contains("\"reason\":\"json_encode_error\""));
    assert!(json_int_err.contains("exceeds canonical JSON safe integer range"));
    assert!(int_err.is_empty());

    int_out.clear();
    assert_eq!(
        json_non_negative_int(
            u64::MAX,
            "entries",
            OutputFormat::Text,
            &mut int_out,
            &mut int_err
        ),
        Err(MunioExitCode::GeneralError)
    );
    assert!(
        String::from_utf8_lossy(&int_err).contains("exceeds canonical JSON safe integer range")
    );

    // `emit_json` routes canonical encoding failures through structured JSON error output.
    int_out.clear();
    int_err.clear();
    assert_eq!(
        emit_json(&mut int_out, &mut int_err, &JsonValue::Int(i64::MAX)),
        MunioExitCode::GeneralError
    );
    let encode_err_json = String::from_utf8_lossy(&int_out);
    assert!(encode_err_json.contains("\"status\":\"error\""));
    assert!(encode_err_json.contains("\"reason\":\"json_encode_error\""));
    assert!(int_err.is_empty());

    // BoundAnchorKey rejects each individual empty field independently.
    let valid_trusted = TrustedComponentKey {
        algorithm: String::from("ed25519"),
        key_id: String::from("anchor-k1"),
        public_key: vec![0xab; 32],
    };
    let valid_bound = BoundAnchorKey::from_trusted_key(&valid_trusted)?;
    assert!(valid_bound.validate().is_ok());

    for bad_trusted in [
        TrustedComponentKey {
            algorithm: String::new(),
            ..valid_trusted.clone()
        },
        TrustedComponentKey {
            key_id: String::new(),
            ..valid_trusted.clone()
        },
        TrustedComponentKey {
            public_key: Vec::new(),
            ..valid_trusted
        },
    ] {
        assert!(matches!(
            BoundAnchorKey::from_trusted_key(&bad_trusted),
            Err(ApproverError::CorruptPrincipalBinding(_))
        ));
    }

    for bad_bound in [
        BoundAnchorKey {
            algorithm: String::new(),
            ..valid_bound.clone()
        },
        BoundAnchorKey {
            key_id: String::new(),
            ..valid_bound
        },
    ] {
        assert!(matches!(
            bad_bound.validate(),
            Err(ApproverError::CorruptPrincipalBinding(_))
        ));
    }

    // `parse_key_list` rejects empty algorithm or empty key_id independently.
    let expected_empty_key_err = Err(ApproverError::InvalidTrustConfig(
        "trust config key algorithm and key_id must not be empty",
    ));
    let JsonValue::Array(empty_alg_entries) =
        parse_mcj1(r#"[{"algorithm":"","key_id":"k1","public_key_hex":"aa"}]"#)
            .map_err(|_| ApproverError::InvalidTrustConfig("test json"))?
    else {
        return Err(ApproverError::InvalidTrustConfig("expected array").into());
    };
    assert_eq!(
        parse_key_list(&empty_alg_entries, true),
        expected_empty_key_err
    );
    let JsonValue::Array(empty_kid_entries) =
        parse_mcj1(r#"[{"algorithm":"ed25519","key_id":"","public_key_hex":"aa"}]"#)
            .map_err(|_| ApproverError::InvalidTrustConfig("test json"))?
    else {
        return Err(ApproverError::InvalidTrustConfig("expected array").into());
    };
    assert_eq!(
        parse_key_list(&empty_kid_entries, true),
        expected_empty_key_err
    );

    // `load_trust_config` rejects CRLF (only `\r`) and multi-line LF (only `\n`) independently
    // with the exact single-line diagnostic before JSON parsing.
    let expected_single_line_err = Some(ApproverError::InvalidTrustConfig(
        "trust config must be a single LF-terminated line",
    ));
    let crlf_path = dir.path().join("trust-crlf.json");
    write_restricted_file(&crlf_path, b"{\"a\":1}\r\n")
        .map_err(|err| ApproverError::Io(err.to_string()))?;
    assert_eq!(
        load_trust_config(&crlf_path).err(),
        expected_single_line_err
    );

    let multi_lf_path = dir.path().join("trust-multi-lf.json");
    write_restricted_file(&multi_lf_path, b"{\"a\":1}\n{}\n")
        .map_err(|err| ApproverError::Io(err.to_string()))?;
    assert_eq!(
        load_trust_config(&multi_lf_path).err(),
        expected_single_line_err
    );

    Ok(())
}

#[test]
fn bound_anchor_key_fingerprint_is_domain_tagged_and_length_prefixed() -> TestResult {
    let key_a = TrustedComponentKey {
        algorithm: String::from("ed25519"),
        key_id: String::from("anc-0"),
        public_key: vec![0xaa, 0xbb, 0xcc, 0xdd],
    };
    let bound_a = BoundAnchorKey::from_trusted_key(&key_a)?;
    let expected_digest = try_sha512_parts(&[
        DOMAIN_BOUND_ANCHOR_KEY_SHA512_TAG.as_bytes(),
        &(key_a.algorithm.len() as u64).to_be_bytes(),
        key_a.algorithm.as_bytes(),
        &(key_a.key_id.len() as u64).to_be_bytes(),
        key_a.key_id.as_bytes(),
        &key_a.public_key,
    ])
    .map_err(|_| ApproverError::CorruptPrincipalBinding("digest"))?;
    assert_eq!(bound_a.public_key_sha512, expected_digest.to_hex());

    // Must differ from untagged raw public-key SHA-512.
    let raw_digest = try_sha512_parts(&[&key_a.public_key])
        .map_err(|_| ApproverError::CorruptPrincipalBinding("digest"))?;
    assert_ne!(bound_a.public_key_sha512, raw_digest.to_hex());

    // Length prefixing prevents algorithm/key_id boundary ambiguity.
    let split_left = BoundAnchorKey::from_trusted_key(&TrustedComponentKey {
        algorithm: String::from("ed25519a"),
        key_id: String::from("bc"),
        public_key: vec![0x01],
    })?;
    let split_right = BoundAnchorKey::from_trusted_key(&TrustedComponentKey {
        algorithm: String::from("ed25519"),
        key_id: String::from("abc"),
        public_key: vec![0x01],
    })?;
    assert_ne!(split_left.public_key_sha512, split_right.public_key_sha512);

    // verify_epoch_trusted_keys rejects duplicate (algorithm, key_id) entries in supplied list.
    let cfg = ApproverPrincipalConfig::new(pid("anchor:dup-check")?, [pid("mgmt:01")?])?
        .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, vec![key_a.clone()])])?;
    assert_eq!(
        cfg.verify_epoch_trusted_keys(&[EpochTrustedKeys::new(1, vec![key_a.clone(), key_a])]),
        Err(ApproverError::CorruptPrincipalBinding(
            "bound_anchor_keys contains duplicate (algorithm, key_id) entry"
        ))
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn approver_anchor_host_open_enforces_bound_keys_before_touching_disk() -> TestResult {
    let dir = TempDir::new("host-open-bind")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let make_signing_keys = || -> Vec<munio_custody::sign::SigningComponentKey> {
        suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, &alg)| munio_custody::sign::SigningComponentKey {
                algorithm: String::from(alg),
                key_id: format!("anc-{idx}"),
                secret_key: munio_custody::secret::SecretVec::new(vec![0x11u8; 32]),
            })
            .collect()
    };
    let trusted_keys: Vec<TrustedComponentKey> = suite
        .component_algorithms()
        .iter()
        .enumerate()
        .map(|(idx, &alg)| TrustedComponentKey {
            algorithm: String::from(alg),
            key_id: format!("anc-{idx}"),
            public_key: vec![u8::try_from(idx + 1).unwrap_or(1)],
        })
        .collect();

    // 1. Missing tail_authenticator fails closed without creating the anchor directory.
    let no_tail_root = dir.path().join("no-tail");
    let hw_store: std::sync::Arc<dyn munio_trust_anchor::TenantHighWaterStore> =
        std::sync::Arc::new(FileTenantHighWaterStore::create(dir.path().join("hw"))?);
    let excluded_gov = vec![TrustedComponentKey {
        algorithm: String::from("ed25519"),
        key_id: String::from("gov-0"),
        public_key: vec![0x99u8; 32],
    }];
    let gov_root_binding = sample_governance_trust_root_binding()?;
    let bound_gov_root = BoundGovernanceTrustRoot::from_binding(&gov_root_binding);
    let bound_cfg = ApproverPrincipalConfig::new(pid("anchor:host-01")?, [pid("mgmt:01")?])?
        .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, trusted_keys.clone())])?
        .with_bound_trusted_governance_keys(&excluded_gov)?
        .with_bound_governance_trust_root(bound_gov_root)
        .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
        .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;
    let cfg_no_tail = AnchorAuthorityConfig::new(suite, make_signing_keys())
        .with_high_water_store(std::sync::Arc::clone(&hw_store))
        .with_excluded_governance_keys(excluded_gov.clone());
    assert!(matches!(
        ApproverAnchorHost::open(
            &no_tail_root,
            bound_cfg.clone(),
            cfg_no_tail,
            AlwaysAcceptSigner
        ),
        Err(ApproverError::TrustAnchor(TrustAnchorError::InvalidInput(
            _
        )))
    ));
    assert!(!no_tail_root.exists());

    // 2. Principal config without bound_epoch_anchor_keys fails closed without creating disk state.
    let unbound_root = dir.path().join("unbound");
    let unbound_cfg = ApproverPrincipalConfig::new(pid("anchor:host-01")?, [pid("mgmt:01")?])?;
    let cfg_with_tail = AnchorAuthorityConfig::new(suite, make_signing_keys())
        .with_high_water_store(std::sync::Arc::clone(&hw_store))
        .with_excluded_governance_keys(excluded_gov.clone())
        .with_tail_authenticator(
            munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, trusted_keys.clone())],
                std::sync::Arc::new(AlwaysAcceptVerifier),
            )
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
        );
    assert!(matches!(
        ApproverAnchorHost::open(
            &unbound_root,
            unbound_cfg,
            cfg_with_tail,
            AlwaysAcceptSigner
        ),
        Err(ApproverError::UnboundAnchorKeys)
    ));
    assert!(!unbound_root.exists());

    // 2b. Principal config with bound keys but without bound crypto policy fails closed
    //     without creating disk state.
    let unbound_policy_root = dir.path().join("unbound-policy");
    let unbound_policy_cfg =
        ApproverPrincipalConfig::new(pid("anchor:host-01")?, [pid("mgmt:01")?])?
            .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, trusted_keys.clone())])?;
    let cfg_for_unbound_policy = AnchorAuthorityConfig::new(suite, make_signing_keys())
        .with_high_water_store(std::sync::Arc::clone(&hw_store))
        .with_excluded_governance_keys(excluded_gov.clone())
        .with_tail_authenticator(
            munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, trusted_keys.clone())],
                std::sync::Arc::new(AlwaysAcceptVerifier),
            )
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
        );
    assert_eq!(
        ApproverAnchorHost::open(
            &unbound_policy_root,
            unbound_policy_cfg,
            cfg_for_unbound_policy,
            AlwaysAcceptSigner
        )
        .err(),
        Some(ApproverError::UnboundCryptoPolicy)
    );
    assert!(!unbound_policy_root.exists());

    // 2c. Principal config without bound_governance_trust_root or without
    //     bound_checkpoint_policy fails closed before touching disk.
    let unbound_gov_root_dir = dir.path().join("unbound-gov-root");
    let unbound_gov_root_cfg =
        ApproverPrincipalConfig::new(pid("anchor:host-01")?, [pid("mgmt:01")?])?
            .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, trusted_keys.clone())])?
            .with_bound_trusted_governance_keys(&excluded_gov)?
            .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite);
    let cfg_for_unbound_gov_root = AnchorAuthorityConfig::new(suite, make_signing_keys())
        .with_high_water_store(std::sync::Arc::clone(&hw_store))
        .with_excluded_governance_keys(excluded_gov.clone())
        .with_tail_authenticator(
            munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, trusted_keys.clone())],
                std::sync::Arc::new(AlwaysAcceptVerifier),
            )
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
        );
    assert_eq!(
        ApproverAnchorHost::open(
            &unbound_gov_root_dir,
            unbound_gov_root_cfg.clone(),
            cfg_for_unbound_gov_root,
            AlwaysAcceptSigner
        )
        .err(),
        Some(ApproverError::UnboundGovernanceTrustRoot)
    );
    assert!(!unbound_gov_root_dir.exists());

    let unbound_cp_root = dir.path().join("unbound-cp");
    let unbound_cp_cfg = unbound_gov_root_cfg.with_bound_governance_trust_root(bound_gov_root);
    let cfg_for_unbound_cp = AnchorAuthorityConfig::new(suite, make_signing_keys())
        .with_high_water_store(std::sync::Arc::clone(&hw_store))
        .with_excluded_governance_keys(excluded_gov.clone())
        .with_tail_authenticator(
            munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, trusted_keys.clone())],
                std::sync::Arc::new(AlwaysAcceptVerifier),
            )
            .with_expected_trust_root(gov_root_binding)
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
        );
    assert_eq!(
        ApproverAnchorHost::open(
            &unbound_cp_root,
            unbound_cp_cfg,
            cfg_for_unbound_cp,
            AlwaysAcceptSigner
        )
        .err(),
        Some(ApproverError::UnboundCheckpointPolicy)
    );
    assert!(!unbound_cp_root.exists());

    // 3. Mismatched key_id in tail_authenticator fails closed without creating disk state.
    let bad_id_root = dir.path().join("bad-id");
    let mut wrong_id_keys = trusted_keys.clone();
    wrong_id_keys[0].key_id = String::from("attacker-0");
    let cfg_bad_id = AnchorAuthorityConfig::new(suite, make_signing_keys())
        .with_high_water_store(std::sync::Arc::clone(&hw_store))
        .with_excluded_governance_keys(excluded_gov.clone())
        .with_tail_authenticator(
            munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, wrong_id_keys)],
                std::sync::Arc::new(AlwaysAcceptVerifier),
            )
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
        );
    assert!(matches!(
        ApproverAnchorHost::open(
            &bad_id_root,
            bound_cfg.clone(),
            cfg_bad_id,
            AlwaysAcceptSigner
        ),
        Err(ApproverError::TrustConfigKeyMismatch)
    ));
    assert!(!bad_id_root.exists());

    // 4. Same key_id with different public-key bytes fails closed without creating disk state.
    let bad_pk_root = dir.path().join("bad-pk");
    let mut wrong_pk_keys = trusted_keys.clone();
    wrong_pk_keys[0].public_key = vec![0xfe, 0xed];
    let cfg_bad_pk = AnchorAuthorityConfig::new(suite, make_signing_keys())
        .with_high_water_store(std::sync::Arc::clone(&hw_store))
        .with_excluded_governance_keys(excluded_gov.clone())
        .with_tail_authenticator(
            munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, wrong_pk_keys)],
                std::sync::Arc::new(AlwaysAcceptVerifier),
            )
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
        );
    assert!(matches!(
        ApproverAnchorHost::open(
            &bad_pk_root,
            bound_cfg.clone(),
            cfg_bad_pk,
            AlwaysAcceptSigner
        ),
        Err(ApproverError::TrustConfigKeyMismatch)
    ));
    assert!(!bad_pk_root.exists());

    // 5. Mismatched bound profile/suite against authority tail policy fails closed without
    //    creating disk state.
    let bad_policy_root = dir.path().join("bad-policy");
    let wrong_policy_cfg = ApproverPrincipalConfig::new(pid("anchor:host-01")?, [pid("mgmt:01")?])?
        .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, trusted_keys.clone())])?
        .with_bound_trusted_governance_keys(&excluded_gov)?
        .with_bound_governance_trust_root(bound_gov_root)
        .with_bound_crypto_policy(
            CryptoProfile::HybridDefenseInDepth,
            SignatureSuite::Mns2Ed25519MlDsa65,
        )
        .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;
    let cfg_for_bad_policy = AnchorAuthorityConfig::new(suite, make_signing_keys())
        .with_high_water_store(std::sync::Arc::clone(&hw_store))
        .with_excluded_governance_keys(excluded_gov.clone())
        .with_tail_authenticator(
            munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, trusted_keys.clone())],
                std::sync::Arc::new(AlwaysAcceptVerifier),
            )
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
        );
    assert_eq!(
        ApproverAnchorHost::open(
            &bad_policy_root,
            wrong_policy_cfg,
            cfg_for_bad_policy,
            AlwaysAcceptSigner
        )
        .err(),
        Some(ApproverError::TrustConfigPolicyMismatch {
            bound_profile: CryptoProfile::HybridDefenseInDepth,
            bound_suite: SignatureSuite::Mns2Ed25519MlDsa65,
            supplied_profile: CryptoProfile::HybridDefenseInDepth,
            supplied_suite: suite,
        })
    );
    assert!(!bad_policy_root.exists());

    // 6. Unpinned ConsistentChainOnly or unbounded u64::MAX tail authenticator fails closed
    //    before touching disk.
    let unpinned_tail_root = dir.path().join("unpinned-tail");
    let cfg_unpinned_tail = AnchorAuthorityConfig::new(suite, make_signing_keys())
        .with_high_water_store(std::sync::Arc::clone(&hw_store))
        .with_excluded_governance_keys(excluded_gov.clone())
        .with_tail_authenticator(
            munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, trusted_keys.clone())],
                std::sync::Arc::new(AlwaysAcceptVerifier),
            )
            .with_expected_trust_root(gov_root_binding),
        );
    assert!(matches!(
        ApproverAnchorHost::open(
            &unpinned_tail_root,
            bound_cfg.clone(),
            cfg_unpinned_tail,
            AlwaysAcceptSigner
        ),
        Err(ApproverError::InvalidCheckpointPolicy(_))
    ));
    assert!(!unpinned_tail_root.exists());

    let unbounded_epoch_root = dir.path().join("unbounded-epoch-tail");
    let cfg_unbounded_epoch = AnchorAuthorityConfig::new(suite, make_signing_keys())
        .with_high_water_store(std::sync::Arc::clone(&hw_store))
        .with_excluded_governance_keys(excluded_gov.clone())
        .with_tail_authenticator(
            munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, trusted_keys.clone())],
                std::sync::Arc::new(AlwaysAcceptVerifier),
            )
            .with_expected_trust_root(gov_root_binding)
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Range {
                min_epoch: 1,
                max_epoch: u64::MAX,
            }),
        );
    assert!(matches!(
        ApproverAnchorHost::open(
            &unbounded_epoch_root,
            bound_cfg.clone(),
            cfg_unbounded_epoch,
            AlwaysAcceptSigner
        ),
        Err(ApproverError::InvalidCheckpointPolicy(_))
    ));
    assert!(!unbounded_epoch_root.exists());

    // 7. Mismatched pinned checkpoint policy on tail authenticator fails closed before disk.
    let bad_cp_root = dir.path().join("bad-cp-policy");
    let cfg_bad_cp = AnchorAuthorityConfig::new(suite, make_signing_keys())
        .with_high_water_store(hw_store)
        .with_excluded_governance_keys(excluded_gov)
        .with_tail_authenticator(
            munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, trusted_keys)],
                std::sync::Arc::new(AlwaysAcceptVerifier),
            )
            .with_expected_trust_root(gov_root_binding)
            .with_checkpoint_trust_binding(2, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
        );
    assert_eq!(
        ApproverAnchorHost::open(&bad_cp_root, bound_cfg, cfg_bad_cp, AlwaysAcceptSigner).err(),
        Some(ApproverError::TrustConfigCheckpointPolicyMismatch {
            bound: sample_bound_checkpoint_policy(),
            supplied: BoundCheckpointPolicy {
                trust_root_id: 2,
                role_id: 1,
                key_set_epoch_min: 1,
                key_set_epoch_max: 1,
            },
        })
    );
    assert!(!bad_cp_root.exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn cli_verify_log_high_water_flags_and_durable_rollback_detection() -> TestResult {
    let dir = TempDir::new("verify-log-hwm")?;
    let anchor_dir = dir.path().join("anchor");
    let anchor_str = anchor_dir.to_string_lossy().into_owned();
    let hw_dir = dir.path().join("highwater");
    let hw_str = hw_dir.to_string_lossy().into_owned();
    let trust_cfg_path = dir.path().join("trust.json");
    write_restricted_file(&trust_cfg_path, sample_trust_config_json().as_bytes())?;
    let trust_str = trust_cfg_path.to_string_lossy().into_owned();
    let tenant = "0193a8b2-7c4d-7e01-8a9b-0123456789cd";

    // Usage errors for missing/duplicate --high-water (verifier-enabled CLI).
    assert_eq!(
        run_cli_with_default_verifier(&["anchor", "verify-log", "--high-water"]).0,
        MunioExitCode::UsageError
    );
    assert_eq!(
        run_cli_with_default_verifier(&[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
            "--trust-config",
            &trust_str,
            "--high-water",
            &hw_str,
            "--high-water",
            &hw_str,
        ])
        .0,
        MunioExitCode::UsageError
    );

    let (code, _, _) = run_cli(&[
        "anchor",
        "init",
        "--anchor-dir",
        &anchor_str,
        "--principal",
        "anchor:hwm-cli",
        "--exclude-principal",
        "mgmt:01",
        "--trust-config",
        &trust_str,
    ]);
    assert_eq!(code, MunioExitCode::Ok);

    // Standalone CLI without a verifier rejects `verify-log` and never touches `--high-water`.
    let (code, _, err) = run_cli(&[
        "anchor",
        "verify-log",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        tenant,
        "--trust-config",
        &trust_str,
        "--high-water",
        &hw_str,
    ]);
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(err.contains("unknown anchor subcommand"));
    assert!(!hw_dir.exists());

    // Append two checkpoints via FileAnchorAuthority.
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let signing_keys: Vec<munio_custody::sign::SigningComponentKey> = suite
        .component_algorithms()
        .iter()
        .enumerate()
        .map(|(idx, &alg)| munio_custody::sign::SigningComponentKey {
            algorithm: String::from(alg),
            key_id: format!("anc-{idx}"),
            secret_key: munio_custody::secret::SecretVec::new(vec![0x11u8; 32]),
        })
        .collect();
    let trusted_keys = sample_full_suite_bound_keys();
    let hw_store = std::sync::Arc::new(FileTenantHighWaterStore::create(&hw_dir)?);
    let authority_cfg = AnchorAuthorityConfig::new(suite, signing_keys)
        .with_high_water_store(hw_store)
        .with_excluded_governance_keys(vec![TrustedComponentKey {
            algorithm: String::from("ed25519"),
            key_id: String::from("gov-0"),
            public_key: test_pk_bytes("ed25519", 0x00),
        }])
        .with_tail_authenticator(
            munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, trusted_keys)],
                std::sync::Arc::new(AlwaysAcceptVerifier),
            )
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
        );
    let mut authority = FileAnchorAuthority::open(&anchor_dir, authority_cfg, AlwaysAcceptSigner)?;
    let tenant_id = TenantId::parse(tenant)?;
    let ack1 = authority.append_checkpoint(munio_trust_anchor::AnchoredFloorRecord {
        tenant_id: tenant_id.clone(),
        trust_root_id: 1,
        role_id: 1,
        sequence: 1,
        floors: munio_kernel::trust::FloorVector {
            trust_floor: 1,
            revocation_epoch: 1,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 1,
        state_digest: Sha512Digest::from_bytes([0x21; 64]),
        prev_checkpoint_digest: munio_trust_anchor::GENESIS_PREV_DIGEST,
    })?;
    let log_path = anchor_dir
        .join("tenants")
        .join(format!("{tenant}.anchor.log"));
    let snapshot_seq1 = fs::read(&log_path)?;
    let lagging_hw_dir = dir.path().join("highwater-seq1");
    let mut copy_stack = vec![(hw_dir.clone(), lagging_hw_dir.clone())];
    while let Some((src, dst)) = copy_stack.pop() {
        create_restricted_dir(&dst)?;
        for entry in fs::read_dir(&src)? {
            let entry = entry?;
            let src_path = entry.path();
            let dst_path = dst.join(entry.file_name());
            if src_path.is_dir() {
                copy_stack.push((src_path, dst_path));
            } else if src_path.is_file() {
                let bytes = fs::read(&src_path)?;
                write_restricted_file(&dst_path, &bytes)?;
            }
        }
    }
    let _ack2 = authority.append_checkpoint(munio_trust_anchor::AnchoredFloorRecord {
        tenant_id,
        trust_root_id: 1,
        role_id: 1,
        sequence: 2,
        floors: munio_kernel::trust::FloorVector {
            trust_floor: 2,
            revocation_epoch: 1,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 1,
        state_digest: Sha512Digest::from_bytes([0x22; 64]),
        prev_checkpoint_digest: ack1.checkpoint_digest,
    })?;

    // Regression: missing --high-water directory MUST fail closed without creating the
    // directory on disk, even when a cryptographic verifier is active.
    let missing_hw_dir = dir.path().join("missing-highwater");
    let missing_hw_str = missing_hw_dir.to_string_lossy().into_owned();
    let missing_hw_args = vec![
        OsString::from("anchor"),
        OsString::from("verify-log"),
        OsString::from("--anchor-dir"),
        OsString::from(&anchor_str),
        OsString::from("--tenant"),
        OsString::from(tenant),
        OsString::from("--trust-config"),
        OsString::from(&trust_str),
        OsString::from("--high-water"),
        OsString::from(&missing_hw_str),
        OsString::from("-o"),
        OsString::from("json"),
    ];
    let mut out = Vec::new();
    let mut err = Vec::new();
    let missing_code =
        run_os_with_default_verifier(&missing_hw_args, &AlwaysAcceptVerifier, &mut out, &mut err);
    assert_eq!(missing_code, MunioExitCode::NotFound);
    assert!(
        !missing_hw_dir.exists(),
        "verify-log --high-water must never create a missing high-water directory"
    );
    let missing_out = String::from_utf8_lossy(&out);
    assert!(missing_out.contains("\"reason\":\"high_water_store_not_found\""));
    assert!(!missing_out.contains("\"rollback_checked\":true"));

    // Regression: an unpaired foreign high-water store MUST fail closed on store-ID pairing
    // mismatch before consulting any rollback coordinates.
    let empty_hw_dir = dir.path().join("empty-highwater");
    let empty_store = FileTenantHighWaterStore::create(&empty_hw_dir)?;
    let empty_hw_str = empty_hw_dir.to_string_lossy().into_owned();
    let empty_hw_args = vec![
        OsString::from("anchor"),
        OsString::from("verify-log"),
        OsString::from("--anchor-dir"),
        OsString::from(&anchor_str),
        OsString::from("--tenant"),
        OsString::from(tenant),
        OsString::from("--trust-config"),
        OsString::from(&trust_str),
        OsString::from("--high-water"),
        OsString::from(&empty_hw_str),
        OsString::from("-o"),
        OsString::from("json"),
    ];
    out.clear();
    err.clear();
    assert_eq!(
        run_os_with_default_verifier(&empty_hw_args, &AlwaysAcceptVerifier, &mut out, &mut err),
        MunioExitCode::ValidationError
    );
    assert!(
        String::from_utf8_lossy(&out)
            .contains("anchor directory is paired with a different high-water store")
    );
    assert!(!String::from_utf8_lossy(&out).contains("\"rollback_checked\":true"));

    // Regression: a PAIRED but empty high-water store MUST fail closed with
    // `missing_high_water_evidence` rather than reporting `rollback_checked=true`.
    let paired_empty_anchor = dir.path().join("anchor-paired-empty");
    let paired_empty_anchor_str = paired_empty_anchor.to_string_lossy().into_owned();
    let (code, _, _) = run_cli(&[
        "anchor",
        "init",
        "--anchor-dir",
        &paired_empty_anchor_str,
        "--principal",
        "anchor:hw-01",
        "--exclude-principal",
        "mgmt:01",
        "--trust-config",
        &trust_str,
    ]);
    assert_eq!(code, MunioExitCode::Ok);
    let anchor_id_bytes = fs::read(anchor_dir.join(".munio-anchor-id"))?;
    write_restricted_file(
        &paired_empty_anchor.join(".munio-anchor-id"),
        &anchor_id_bytes,
    )?;
    {
        let lock = munio_trust_anchor::initialize_anchor_dir_locked(&paired_empty_anchor)?;
        munio_trust_anchor::pin_anchor_high_water_pairing(&lock, &empty_store)?;
    }
    write_restricted_file(
        &paired_empty_anchor
            .join("tenants")
            .join(format!("{tenant}.anchor.log")),
        &snapshot_seq1,
    )?;
    let paired_empty_hw_args = vec![
        OsString::from("anchor"),
        OsString::from("verify-log"),
        OsString::from("--anchor-dir"),
        OsString::from(&paired_empty_anchor_str),
        OsString::from("--tenant"),
        OsString::from(tenant),
        OsString::from("--trust-config"),
        OsString::from(&trust_str),
        OsString::from("--high-water"),
        OsString::from(&empty_hw_str),
        OsString::from("-o"),
        OsString::from("json"),
    ];
    out.clear();
    err.clear();
    assert_eq!(
        run_os_with_default_verifier(
            &paired_empty_hw_args,
            &AlwaysAcceptVerifier,
            &mut out,
            &mut err
        ),
        MunioExitCode::ValidationError
    );
    assert!(String::from_utf8_lossy(&out).contains("\"reason\":\"missing_high_water_evidence\""));
    assert!(!String::from_utf8_lossy(&out).contains("\"rollback_checked\":true"));

    // Regression: a PAIRED high-water store that holds only another tenant MUST ALSO fail
    // closed with `missing_high_water_evidence`.
    let other_hw_dir = dir.path().join("other-tenant-highwater");
    let other_hw_store = FileTenantHighWaterStore::create(&other_hw_dir)?;
    let other_tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ee")?;
    let paired_other_anchor = dir.path().join("anchor-paired-other");
    let paired_other_anchor_str = paired_other_anchor.to_string_lossy().into_owned();
    let (code, _, _) = run_cli(&[
        "anchor",
        "init",
        "--anchor-dir",
        &paired_other_anchor_str,
        "--principal",
        "anchor:hw-01",
        "--exclude-principal",
        "mgmt:01",
        "--trust-config",
        &trust_str,
    ]);
    assert_eq!(code, MunioExitCode::Ok);
    write_restricted_file(
        &paired_other_anchor.join(".munio-anchor-id"),
        &anchor_id_bytes,
    )?;
    {
        let lock = munio_trust_anchor::initialize_anchor_dir_locked(&paired_other_anchor)?;
        munio_trust_anchor::pin_anchor_high_water_pairing(&lock, &other_hw_store)?;
    }
    munio_trust_anchor::TenantHighWaterStore::record(
        &other_hw_store,
        &other_tenant,
        munio_trust_anchor::TenantHighWater {
            sequence: 9,
            checkpoint_digest: Sha512Digest::from_bytes([0x99; 64]),
        },
    )?;
    write_restricted_file(
        &paired_other_anchor
            .join("tenants")
            .join(format!("{tenant}.anchor.log")),
        &snapshot_seq1,
    )?;
    let other_hw_str = other_hw_dir.to_string_lossy().into_owned();
    let other_hw_args = vec![
        OsString::from("anchor"),
        OsString::from("verify-log"),
        OsString::from("--anchor-dir"),
        OsString::from(&paired_other_anchor_str),
        OsString::from("--tenant"),
        OsString::from(tenant),
        OsString::from("--trust-config"),
        OsString::from(&trust_str),
        OsString::from("--high-water"),
        OsString::from(&other_hw_str),
    ];
    out.clear();
    err.clear();
    assert_eq!(
        run_os_with_default_verifier(&other_hw_args, &AlwaysAcceptVerifier, &mut out, &mut err),
        MunioExitCode::ValidationError
    );
    assert!(String::from_utf8_lossy(&err).contains("no persisted rollback coordinate"));

    // Pointing --high-water at the anchor directory itself fails closed (marker separation).
    let overlap_args = vec![
        OsString::from("anchor"),
        OsString::from("verify-log"),
        OsString::from("--anchor-dir"),
        OsString::from(&anchor_str),
        OsString::from("--tenant"),
        OsString::from(tenant),
        OsString::from("--trust-config"),
        OsString::from(&trust_str),
        OsString::from("--high-water"),
        OsString::from(&anchor_str),
    ];
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        run_os_with_default_verifier(&overlap_args, &AlwaysAcceptVerifier, &mut out, &mut err),
        MunioExitCode::ValidationError
    );

    // Omitting both --high-water and --no-rollback-check fails closed with UsageError,
    // and combining both flags also fails closed with UsageError.
    let missing_mode_args = vec![
        OsString::from("anchor"),
        OsString::from("verify-log"),
        OsString::from("--anchor-dir"),
        OsString::from(&anchor_str),
        OsString::from("--tenant"),
        OsString::from(tenant),
        OsString::from("--trust-config"),
        OsString::from(&trust_str),
    ];
    out.clear();
    err.clear();
    assert_eq!(
        run_os_with_default_verifier(
            &missing_mode_args,
            &AlwaysAcceptVerifier,
            &mut out,
            &mut err
        ),
        MunioExitCode::UsageError
    );
    let both_mode_args = vec![
        OsString::from("anchor"),
        OsString::from("verify-log"),
        OsString::from("--anchor-dir"),
        OsString::from(&anchor_str),
        OsString::from("--tenant"),
        OsString::from(tenant),
        OsString::from("--trust-config"),
        OsString::from(&trust_str),
        OsString::from("--high-water"),
        OsString::from(&hw_str),
        OsString::from("--no-rollback-check"),
    ];
    out.clear();
    err.clear();
    assert_eq!(
        run_os_with_default_verifier(&both_mode_args, &AlwaysAcceptVerifier, &mut out, &mut err),
        MunioExitCode::UsageError
    );

    // With explicit --no-rollback-check: reports explicit no-rollback-check notice in text and JSON.
    let no_hw_text = vec![
        OsString::from("anchor"),
        OsString::from("verify-log"),
        OsString::from("--anchor-dir"),
        OsString::from(&anchor_str),
        OsString::from("--tenant"),
        OsString::from(tenant),
        OsString::from("--trust-config"),
        OsString::from(&trust_str),
        OsString::from("--no-rollback-check"),
    ];
    out.clear();
    err.clear();
    assert_eq!(
        run_os_with_default_verifier(&no_hw_text, &AlwaysAcceptVerifier, &mut out, &mut err),
        MunioExitCode::Ok
    );
    let no_hw_text_out = String::from_utf8_lossy(&out);
    assert!(no_hw_text_out.starts_with("rollback_unchecked principal="));
    assert!(!no_hw_text_out.starts_with("verified "));
    assert!(no_hw_text_out.contains("governance_separation_enforced=true"));
    assert!(
        no_hw_text_out.contains("verification_mode=authenticated_governed_without_rollback_check")
    );

    let no_hw_json = [
        no_hw_text,
        vec![OsString::from("-o"), OsString::from("json")],
    ]
    .concat();
    out.clear();
    err.clear();
    assert_eq!(
        run_os_with_default_verifier(&no_hw_json, &AlwaysAcceptVerifier, &mut out, &mut err),
        MunioExitCode::Ok
    );
    let no_hw_json_out = String::from_utf8_lossy(&out);
    assert!(no_hw_json_out.contains("\"rollback_checked\":false"));
    assert!(no_hw_json_out.contains("\"governance_separation_enforced\":true"));
    assert!(
        no_hw_json_out
            .contains("\"verification_mode\":\"authenticated_governed_without_rollback_check\"")
    );

    // With --high-water: compares read-only against authority's persisted seq=2 high-water mark
    // and reports rollback_checked=true.
    let hw_text = vec![
        OsString::from("anchor"),
        OsString::from("verify-log"),
        OsString::from("--anchor-dir"),
        OsString::from(&anchor_str),
        OsString::from("--tenant"),
        OsString::from(tenant),
        OsString::from("--trust-config"),
        OsString::from(&trust_str),
        OsString::from("--high-water"),
        OsString::from(&hw_str),
    ];
    out.clear();
    err.clear();
    assert_eq!(
        run_os_with_default_verifier(&hw_text, &AlwaysAcceptVerifier, &mut out, &mut err),
        MunioExitCode::Ok
    );
    let text_out = String::from_utf8_lossy(&out);
    assert!(text_out.contains("verified principal="));
    assert!(text_out.contains("governance_separation_enforced=true"));
    assert!(text_out.contains("verification_mode=authenticated_governed_rollback_checked"));
    assert!(!text_out.contains("verification_mode=authenticated_governed_without_rollback_check"));
    assert!(text_out.contains("high_water_sequence=2"));
    assert!(text_out.contains("latest_beyond_high_water=false"));
    assert!(!text_out.contains("no rollback check"));

    let hw_json = [
        hw_text.clone(),
        vec![OsString::from("-o"), OsString::from("json")],
    ]
    .concat();
    out.clear();
    err.clear();
    assert_eq!(
        run_os_with_default_verifier(&hw_json, &AlwaysAcceptVerifier, &mut out, &mut err),
        MunioExitCode::Ok
    );
    let hw_json_out = String::from_utf8_lossy(&out);
    assert!(hw_json_out.contains("\"rollback_checked\":true"));
    assert!(hw_json_out.contains("\"governance_separation_enforced\":true"));
    assert!(
        hw_json_out.contains("\"verification_mode\":\"authenticated_governed_rollback_checked\"")
    );
    assert!(hw_json_out.contains("\"high_water_sequence\":2"));
    assert!(hw_json_out.contains("\"latest_beyond_high_water\":false"));

    // With a lagging high-water store (seq=1 while log has seq=2): reports
    // high_water_sequence=1 and latest_beyond_high_water=true in both text and JSON.
    let lagging_hw_str = lagging_hw_dir.to_string_lossy().into_owned();
    let lagging_hw_text = vec![
        OsString::from("anchor"),
        OsString::from("verify-log"),
        OsString::from("--anchor-dir"),
        OsString::from(&anchor_str),
        OsString::from("--tenant"),
        OsString::from(tenant),
        OsString::from("--trust-config"),
        OsString::from(&trust_str),
        OsString::from("--high-water"),
        OsString::from(&lagging_hw_str),
    ];
    out.clear();
    err.clear();
    assert_eq!(
        run_os_with_default_verifier(&lagging_hw_text, &AlwaysAcceptVerifier, &mut out, &mut err),
        MunioExitCode::Ok
    );
    let lagging_text_out = String::from_utf8_lossy(&out);
    assert!(lagging_text_out.contains("verified principal="));
    assert!(lagging_text_out.contains("high_water_sequence=1"));
    assert!(lagging_text_out.contains("latest_beyond_high_water=true"));

    let lagging_hw_json = [
        lagging_hw_text,
        vec![OsString::from("-o"), OsString::from("json")],
    ]
    .concat();
    out.clear();
    err.clear();
    assert_eq!(
        run_os_with_default_verifier(&lagging_hw_json, &AlwaysAcceptVerifier, &mut out, &mut err),
        MunioExitCode::Ok
    );
    let lagging_json_out = String::from_utf8_lossy(&out);
    assert!(lagging_json_out.contains("\"rollback_checked\":true"));
    assert!(lagging_json_out.contains("\"high_water_sequence\":1"));
    assert!(lagging_json_out.contains("\"latest_beyond_high_water\":true"));

    // Whole-file snapshot rollback to seq=1 MUST fail closed under --high-water.
    write_restricted_file(&log_path, &snapshot_seq1)?;
    out.clear();
    err.clear();
    assert_eq!(
        run_os_with_default_verifier(&hw_text, &AlwaysAcceptVerifier, &mut out, &mut err),
        MunioExitCode::PolicyRefused
    );
    assert!(
        String::from_utf8_lossy(&err)
            .contains("trust-anchor sequence regression: candidate 1 behind current 2")
    );

    // Deleting the tenant log completely MUST ALSO fail closed under --high-water.
    fs::remove_file(&log_path)?;
    out.clear();
    err.clear();
    assert_eq!(
        run_os_with_default_verifier(&hw_text, &AlwaysAcceptVerifier, &mut out, &mut err),
        MunioExitCode::PolicyRefused
    );
    assert!(
        String::from_utf8_lossy(&err)
            .contains("trust-anchor sequence regression: candidate 0 behind current 2")
    );
    Ok(())
}

#[test]
fn principal_temp_filename_grammar_is_strict() {
    assert!(is_approver_principal_temp_filename(
        ".approver-principal-tmp-1234-0"
    ));
    assert!(is_approver_principal_temp_filename(
        ".approver-principal-tmp-99-42"
    ));
    for bad in [
        "",
        ".approver-principal-tmp-",
        ".approver-principal-tmp-1234",
        ".approver-principal-tmp-1234-",
        ".approver-principal-tmp--1",
        ".approver-principal-tmp-1234-1-extra",
        ".approver-principal-tmp-abc-1",
        ".approver-principal-tmp-1234-xyz",
        ".anchor-tmp-1234-0",
        "unrelated-alias",
    ] {
        assert!(
            !is_approver_principal_temp_filename(bad),
            "expected invalid staging filename: {bad:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn interrupted_principal_staging_recovers_while_unrelated_hard_links_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::MetadataExt as _;

    let dir = TempDir::new("munio-approver-staging-recovery")?;
    let anchor_dir = dir.path().join("anchor");
    let cfg = ApproverPrincipalConfig::new(pid("anchor:recover")?, [pid("mgmt:recover")?])?
        .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(
            1,
            vec![sample_single_bound_key()],
        )])?
        .with_bound_trusted_governance_keys(&[sample_single_bound_governance_key()])?
        .with_bound_governance_trust_root(sample_bound_governance_trust_root()?)
        .with_bound_crypto_policy(
            CryptoProfile::HybridDefenseInDepth,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
        )
        .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;

    // 0. Guard drop resets fault injection if unconsumed, and staging stat predicate enforces
    //    every ownership/mode/type clause independently.
    {
        let _unused = principal_fault_injection::fail_next_unlink();
    }
    assert!(!principal_fault_injection::take_fail_next_unlink());
    let valid_stat = ChildStat {
        dev: 1,
        ino: 42,
        mode: 0o600,
        uid: 1000,
        nlink: 1,
        size: 16,
        mtime_sec: 0,
        mtime_nsec: 0,
        ctime_sec: 0,
        ctime_nsec: 0,
        is_file: true,
        is_dir: false,
        is_symlink: false,
    };
    assert!(is_valid_owned_principal_staging_stat(&valid_stat, 1000));
    assert!(!is_valid_owned_principal_staging_stat(
        &ChildStat {
            is_file: false,
            ..valid_stat
        },
        1000
    ));
    assert!(!is_valid_owned_principal_staging_stat(
        &ChildStat {
            is_symlink: true,
            ..valid_stat
        },
        1000
    ));
    assert!(!is_valid_owned_principal_staging_stat(
        &ChildStat {
            uid: 1001,
            ..valid_stat
        },
        1000
    ));
    assert!(!is_valid_owned_principal_staging_stat(
        &ChildStat {
            mode: 0o640,
            ..valid_stat
        },
        1000
    ));
    assert!(!is_valid_owned_principal_staging_stat(
        &ChildStat {
            mode: 0o604,
            ..valid_stat
        },
        1000
    ));

    // 1. Inject post-link unlink failure: install MUST surface OutcomeUncertain instead of
    //    silently succeeding with nlink == 2 or implying the binding was not written.
    {
        let _fault = principal_fault_injection::fail_next_unlink();
        let err = bind_anchor_principal(&anchor_dir, &cfg);
        match err {
            Err(ApproverError::OutcomeUncertain(msg)) => {
                assert!(
                    msg.contains("principal binding may already be committed on disk"),
                    "unexpected OutcomeUncertain message: {msg}"
                );
                assert!(
                    msg.contains("munio-approve anchor init"),
                    "missing remediation hint in OutcomeUncertain message: {msg}"
                );
            }
            other => {
                return Err(format!(
                    "expected OutcomeUncertain when post-link staging unlink fails, got {other:?}"
                )
                .into());
            }
        }
    }
    let principal_path = anchor_dir.join(APPROVER_PRINCIPAL_FILE);
    assert_eq!(fs::symlink_metadata(&principal_path)?.nlink(), 2);

    // Read-only readers still fail closed on nlink > 1 until exclusive recovery runs,
    // surfacing a dedicated remediation message for interrupted staging aliases.
    assert_eq!(
        read_bound_principal(&anchor_dir),
        Err(ApproverError::CorruptPrincipalBinding(
            "interrupted approver principal installation left a temporary .approver-principal-tmp-* hard-link alias; re-run `munio-approve anchor init` with the original binding arguments to recover"
        ))
    );

    // 2. Subsequent bind_anchor_principal recovers the interrupted staging alias under
    //    exclusive lock, restores nlink == 1, and succeeds idempotently.
    assert_eq!(
        bind_anchor_principal(&anchor_dir, &cfg)?.as_str(),
        "anchor:recover"
    );
    assert_eq!(fs::symlink_metadata(&principal_path)?.nlink(), 1);
    assert_eq!(
        read_bound_principal(&anchor_dir)?.as_str(),
        "anchor:recover"
    );

    // When the principal file already exists (`installed == false`), a staging unlink failure
    // does not represent an uncertain installation and surfaces `ApproverError::Io`.
    {
        let root_handle = TrustedDirHandle::open_existing(&anchor_dir)?;
        let serialized = serialize_principal_policy(&cfg)?;
        let _fault = principal_fault_injection::fail_next_unlink();
        let err = install_principal_file_no_replace(&root_handle, &serialized);
        assert!(
            matches!(err, Err(ApproverError::Io(_))),
            "expected Io error when existing-file staging unlink fails, got {err:?}"
        );
    }
    // Sweep the orphaned staging file left by the injected failure above.
    assert_eq!(
        bind_anchor_principal(&anchor_dir, &cfg)?.as_str(),
        "anchor:recover"
    );
    // Helper formatting preserves both primary and cleanup errors.
    let attached = attach_approver_cleanup_error(
        ApproverError::Io(String::from("write failed")),
        &TrustAnchorError::Io(String::from("unlink failed")),
    );
    let attached_msg = attached.to_string();
    assert!(attached_msg.contains("write failed"));
    assert!(attached_msg.contains("staging cleanup failed"));
    assert!(attached_msg.contains("unlink failed"));

    // Also sweep an abandoned nlink == 1 staging file during subsequent exclusive bind.
    let orphan_tmp = anchor_dir.join(".approver-principal-tmp-99999-7");
    write_restricted_file(&orphan_tmp, b"abandoned")?;
    assert!(orphan_tmp.exists());
    assert_eq!(
        bind_anchor_principal(&anchor_dir, &cfg)?.as_str(),
        "anchor:recover"
    );
    assert!(!orphan_tmp.exists());

    // Also verify an unrelated hard-linked staging file (nlink == 2, different inode from
    // principal) is NOT unlinked by recovery.
    let linked_tmp = anchor_dir.join(".approver-principal-tmp-77777-2");
    let linked_tmp_peer = anchor_dir.join("external-peer");
    write_restricted_file(&linked_tmp, b"not-an-orphan")?;
    fs::hard_link(&linked_tmp, &linked_tmp_peer)?;
    assert_eq!(
        bind_anchor_principal(&anchor_dir, &cfg)?.as_str(),
        "anchor:recover"
    );
    assert!(linked_tmp.exists());
    assert!(linked_tmp_peer.exists());
    fs::remove_file(&linked_tmp)?;
    fs::remove_file(&linked_tmp_peer)?;

    // 3. Simulated crash leaving a valid staging hard-link alias recovers cleanly.
    let staging_alias = anchor_dir.join(".approver-principal-tmp-4242-9");
    fs::hard_link(&principal_path, &staging_alias)?;
    assert_eq!(fs::symlink_metadata(&principal_path)?.nlink(), 2);
    assert_eq!(
        bind_anchor_principal(&anchor_dir, &cfg)?.as_str(),
        "anchor:recover"
    );
    assert!(!staging_alias.exists());
    assert_eq!(fs::symlink_metadata(&principal_path)?.nlink(), 1);

    // 4. Unrelated hard link MUST fail closed and NEVER be unlinked, even when a separate
    //    non-aliasing staging file exists in the same directory.
    let unrelated_alias = anchor_dir.join("attacker-alias");
    let non_aliasing_tmp = anchor_dir.join(".approver-principal-tmp-88888-1");
    write_restricted_file(&non_aliasing_tmp, b"separate-inode")?;
    fs::hard_link(&principal_path, &unrelated_alias)?;
    assert_eq!(
        bind_anchor_principal(&anchor_dir, &cfg),
        Err(ApproverError::CorruptPrincipalBinding(
            "hard-linked file refused inside anchor directory"
        ))
    );
    assert!(unrelated_alias.exists());
    assert!(non_aliasing_tmp.exists());
    fs::remove_file(&non_aliasing_tmp)?;

    // 5. Mixed hard links (1 valid staging alias + 1 unrelated alias -> nlink == 3) MUST fail
    //    closed pre-lock without touching either link.
    let mixed_staging = anchor_dir.join(".approver-principal-tmp-5555-3");
    fs::hard_link(&principal_path, &mixed_staging)?;
    assert_eq!(fs::symlink_metadata(&principal_path)?.nlink(), 3);
    assert_eq!(
        bind_anchor_principal(&anchor_dir, &cfg),
        Err(ApproverError::CorruptPrincipalBinding(
            "hard-linked file refused inside anchor directory"
        ))
    );
    assert!(unrelated_alias.exists());
    assert!(mixed_staging.exists());

    // 6. Hard-linked principal file with disallowed group/other permissions MUST fail closed
    //    directly as a hard-link refusal even when its only peer carries a staging filename.
    fs::remove_file(&unrelated_alias)?;
    fs::remove_file(&mixed_staging)?;
    fs::remove_file(&principal_path)?;
    fs::write(&principal_path, b"permissive-principal")?;
    let permissive_mode = fs::symlink_metadata(&principal_path)?.mode();
    if (permissive_mode & 0o077) != 0 {
        let staging_peer = anchor_dir.join(".approver-principal-tmp-6666-1");
        fs::hard_link(&principal_path, &staging_peer)?;
        assert_eq!(
            bind_anchor_principal(&anchor_dir, &cfg),
            Err(ApproverError::CorruptPrincipalBinding(
                "hard-linked file refused inside anchor directory"
            ))
        );
        assert!(staging_peer.exists());
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn verify_log_supports_extended_trust_config_and_context_policy_inputs()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new("munio-approver-extended-policy")?;
    let anchor_dir = dir.path().join("anchor");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let anchor_keys: Vec<TrustedComponentKey> = suite
        .component_algorithms()
        .iter()
        .enumerate()
        .map(|(idx, &alg)| TrustedComponentKey {
            algorithm: String::from(alg),
            key_id: format!("anc-ext-{idx}"),
            public_key: test_pk_bytes(alg, u8::try_from(idx + 1).unwrap_or(1)),
        })
        .collect();
    let signing_keys: Vec<munio_custody::sign::SigningComponentKey> = suite
        .component_algorithms()
        .iter()
        .enumerate()
        .map(|(idx, &alg)| munio_custody::sign::SigningComponentKey {
            algorithm: String::from(alg),
            key_id: format!("anc-ext-{idx}"),
            secret_key: munio_custody::secret::SecretVec::new(vec![0x11u8; 32]),
        })
        .collect();
    let gov_keys = vec![
        TrustedComponentKey {
            algorithm: String::from("ed25519"),
            key_id: String::from("gov-root-ed"),
            public_key: test_pk_bytes("ed25519", 0x91),
        },
        TrustedComponentKey {
            algorithm: String::from("ml-dsa-65"),
            key_id: String::from("gov-root-mldsa"),
            public_key: test_pk_bytes("ml-dsa-65", 0x92),
        },
        TrustedComponentKey {
            algorithm: String::from("slh-dsa-sha2-192s"),
            key_id: String::from("gov-root-slh"),
            public_key: test_pk_bytes("slh-dsa-sha2-192s", 0x93),
        },
    ];
    let alt_gov_keys = vec![
        TrustedComponentKey {
            algorithm: String::from("ed25519"),
            key_id: String::from("gov-alt-ed"),
            public_key: test_pk_bytes("ed25519", 0xa1),
        },
        TrustedComponentKey {
            algorithm: String::from("ml-dsa-65"),
            key_id: String::from("gov-alt-mldsa"),
            public_key: test_pk_bytes("ml-dsa-65", 0xa2),
        },
        TrustedComponentKey {
            algorithm: String::from("slh-dsa-sha2-192s"),
            key_id: String::from("gov-alt-slh"),
            public_key: test_pk_bytes("slh-dsa-sha2-192s", 0xa3),
        },
    ];
    let reg_primary =
        GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
            root_epoch: 1,
            governance_suite: suite,
            trusted_keys: gov_keys.clone(),
        }])?;
    let reg_alt =
        GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
            root_epoch: 2,
            governance_suite: suite,
            trusted_keys: alt_gov_keys,
        }])?;
    let primary_binding = reg_primary.active_root().binding();
    let alt_binding = reg_alt.active_root().binding();

    let hw_store: std::sync::Arc<dyn munio_trust_anchor::TenantHighWaterStore> =
        std::sync::Arc::new(FileTenantHighWaterStore::create(dir.path().join("hw"))?);
    let pcfg = ApproverPrincipalConfig::new(pid("anchor:ext-pol")?, [pid("mgmt:ext-pol")?])?
        .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, anchor_keys.clone())])?
        .with_bound_trusted_governance_keys(&gov_keys)?
        .with_bound_governance_trust_root(BoundGovernanceTrustRoot::from_binding(&primary_binding))
        .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
        .with_bound_observed_assurance_label(Some(AssuranceLabel::FullDiversity))
        .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;
    let mut host = ApproverAnchorHost::open(
        &anchor_dir,
        pcfg,
        AnchorAuthorityConfig::new(suite, signing_keys)
            .with_high_water_store(hw_store)
            .with_excluded_governance_keys(gov_keys.clone())
            .with_tail_authenticator(
                munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                    vec![EpochTrustedKeys::new(1, anchor_keys.clone())],
                    std::sync::Arc::new(AlwaysAcceptVerifier),
                )
                .with_observed_assurance_label(Some(AssuranceLabel::FullDiversity))
                .with_expected_trust_root(primary_binding)
                .with_checkpoint_trust_binding(1, 1)
                .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
            ),
        AlwaysAcceptSigner,
    )?;
    let tenant = "11111111-1111-4111-8111-111111111111";
    assert_eq!(host.principal().as_str(), "anchor:ext-pol");
    assert_eq!(
        host.principal_policy().authority_principal(),
        host.principal()
    );
    assert!(
        host.assert_principal_isolated(&pid("anchor:ext-pol")?)
            .is_err()
    );
    assert!(host.assert_principal_isolated(&pid("mgmt:other")?).is_ok());
    assert_eq!(host.authority().suite(), suite);
    let _ = host
        .authority_mut()
        .append_checkpoint(munio_trust_anchor::AnchoredFloorRecord {
            tenant_id: TenantId::parse(tenant)?,
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: munio_kernel::trust::FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 0,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x41; 64]),
            prev_checkpoint_digest: munio_trust_anchor::GENESIS_PREV_DIGEST,
        })?;
    drop(host);
    let anchor_id = read_anchor_id_from_dir(&anchor_dir)?;

    let keys_to_json = |keys: &[TrustedComponentKey]| -> JsonValue {
        JsonValue::Array(
            keys.iter()
                .map(|k| {
                    let mut m = BTreeMap::new();
                    m.insert(
                        String::from("algorithm"),
                        JsonValue::String(k.algorithm.clone()),
                    );
                    m.insert(String::from("key_id"), JsonValue::String(k.key_id.clone()));
                    let hex: String = k.public_key.iter().map(|b| format!("{b:02x}")).collect();
                    m.insert(String::from("public_key_hex"), JsonValue::String(hex));
                    JsonValue::Object(m)
                })
                .collect(),
        )
    };
    let build_tc = |profile: &str,
                    suite_str: &str,
                    profile_epoch: Option<i64>,
                    label: Option<&str>,
                    include_root: bool,
                    root_keys: &[TrustedComponentKey]|
     -> Result<String, Box<dyn std::error::Error>> {
        let mut m = BTreeMap::new();
        m.insert(String::from("checkpoint_role_id"), JsonValue::Int(1));
        m.insert(String::from("checkpoint_trust_root_id"), JsonValue::Int(1));
        let mut ep_entry = BTreeMap::new();
        ep_entry.insert(String::from("key_set_epoch"), JsonValue::Int(1));
        ep_entry.insert(String::from("trusted_keys"), keys_to_json(&anchor_keys));
        m.insert(
            String::from("epoch_trusted_keys"),
            JsonValue::Array(vec![JsonValue::Object(ep_entry)]),
        );
        m.insert(String::from("governance_keys"), keys_to_json(&gov_keys));
        if include_root {
            let mut r = BTreeMap::new();
            r.insert(
                String::from("governance_suite"),
                JsonValue::String(String::from(suite.as_str())),
            );
            r.insert(String::from("root_epoch"), JsonValue::Int(1));
            r.insert(String::from("trusted_keys"), keys_to_json(root_keys));
            m.insert(String::from("governance_trust_root"), JsonValue::Object(r));
        }
        m.insert(String::from("key_set_epoch_max"), JsonValue::Int(1));
        m.insert(String::from("key_set_epoch_min"), JsonValue::Int(1));
        if let Some(lbl) = label {
            m.insert(
                String::from("observed_assurance_label"),
                JsonValue::String(String::from(lbl)),
            );
        }
        m.insert(
            String::from("profile"),
            JsonValue::String(String::from(profile)),
        );
        if let Some(ep) = profile_epoch {
            m.insert(String::from("profile_epoch"), JsonValue::Int(ep));
        }
        m.insert(
            String::from("suite"),
            JsonValue::String(String::from(suite_str)),
        );
        let mut s = JsonValue::Object(m).to_canonical_string()?;
        s.push('\n');
        Ok(s)
    };

    let tc_path = dir.path().join("tc.json");
    let anchor_str = anchor_dir.to_string_lossy().into_owned();
    let tc_str = tc_path.to_string_lossy().into_owned();
    let verify_args = vec![
        OsString::from("anchor"),
        OsString::from("verify-log"),
        OsString::from("--anchor-dir"),
        OsString::from(&anchor_str),
        OsString::from("--tenant"),
        OsString::from(tenant),
        OsString::from("--trust-config"),
        OsString::from(&tc_str),
        OsString::from("--no-rollback-check"),
    ];
    let epoch_anchor_keys = [EpochTrustedKeys::new(1, anchor_keys.clone())];

    // 1. Valid genesis config with matching observed_assurance_label + governance_trust_root
    //    and matching verification context succeeds.
    write_restricted_file(
        &tc_path,
        build_tc(
            "hybrid-defense-in-depth",
            suite.as_str(),
            Some(0),
            Some("full-diversity"),
            true,
            &gov_keys,
        )?
        .as_bytes(),
    )?;
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        run_os_with_context(
            &verify_args,
            Some(
                AnchorVerificationContext::new_with_epoch_trusted_keys(
                    &AlwaysAcceptVerifier,
                    anchor_id,
                    CryptoProfile::HybridDefenseInDepth,
                    suite,
                    &epoch_anchor_keys,
                    sample_checkpoint_trust_policy(),
                    sample_key_set_epoch_policy(),
                    &primary_binding,
                )?
                .with_expected_observed_assurance_label(Some(AssuranceLabel::FullDiversity))
            ),
            &mut out,
            &mut err,
        ),
        MunioExitCode::Ok
    );

    // 1b. Cross-anchor substitution fails closed when expected_anchor_id disagrees with
    //     the on-disk .munio-anchor-id even under --no-rollback-check.
    out.clear();
    err.clear();
    assert_eq!(
        run_os_with_context(
            &verify_args,
            Some(
                AnchorVerificationContext::new_with_epoch_trusted_keys(
                    &AlwaysAcceptVerifier,
                    AnchorId::from_bytes([0xff; 32])?,
                    CryptoProfile::HybridDefenseInDepth,
                    suite,
                    &epoch_anchor_keys,
                    sample_checkpoint_trust_policy(),
                    sample_key_set_epoch_policy(),
                    &primary_binding,
                )?
                .with_expected_observed_assurance_label(Some(AssuranceLabel::FullDiversity))
            ),
            &mut out,
            &mut err,
        ),
        MunioExitCode::ValidationError
    );
    assert!(
        String::from_utf8_lossy(&err).contains("trust-anchor checkpoint coordinate mismatch"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&err)
    );

    // 2. Disagreeing governance_trust_root between trust-config and context fails closed.
    out.clear();
    err.clear();
    assert_eq!(
        run_os_with_context(
            &verify_args,
            Some(
                AnchorVerificationContext::new_with_epoch_trusted_keys(
                    &AlwaysAcceptVerifier,
                    anchor_id,
                    CryptoProfile::HybridDefenseInDepth,
                    suite,
                    &epoch_anchor_keys,
                    sample_checkpoint_trust_policy(),
                    sample_key_set_epoch_policy(),
                    &primary_binding,
                )?
                .with_expected_observed_assurance_label(Some(AssuranceLabel::FullDiversity))
                .with_expected_trust_root(&alt_binding)
            ),
            &mut out,
            &mut err,
        ),
        MunioExitCode::ValidationError
    );
    assert!(
        String::from_utf8_lossy(&err)
            .contains("trust config governance_trust_root disagrees with verification context")
    );

    // 3. Mismatched observed_assurance_label fails closed against bound principal policy.
    write_restricted_file(
        &tc_path,
        build_tc(
            "hybrid-defense-in-depth",
            suite.as_str(),
            Some(0),
            Some("reduced-diversity"),
            true,
            &gov_keys,
        )?
        .as_bytes(),
    )?;
    out.clear();
    err.clear();
    assert_eq!(
        run_os_with_context(
            &verify_args,
            Some(
                AnchorVerificationContext::new_with_epoch_trusted_keys(
                    &AlwaysAcceptVerifier,
                    anchor_id,
                    CryptoProfile::HybridDefenseInDepth,
                    suite,
                    &epoch_anchor_keys,
                    sample_checkpoint_trust_policy(),
                    sample_key_set_epoch_policy(),
                    &primary_binding,
                )?
                .with_expected_observed_assurance_label(Some(AssuranceLabel::FullDiversity))
            ),
            &mut out,
            &mut err,
        ),
        MunioExitCode::PolicyRefused
    );

    // 4a. Bootstrap context omitting expected_trust_root against an enforced anchor fails
    //     closed with PolicyRefused (`invalid_verification_context`).
    write_restricted_file(
        &tc_path,
        build_tc(
            "hybrid-defense-in-depth",
            suite.as_str(),
            Some(0),
            Some("full-diversity"),
            true,
            &gov_keys,
        )?
        .as_bytes(),
    )?;
    out.clear();
    err.clear();
    assert_eq!(
            run_os_with_context(
                &verify_args,
                Some(
                    AnchorVerificationContext::new_with_epoch_trusted_keys_bootstrap_without_trust_root(
                        &AlwaysAcceptVerifier,
                        anchor_id,
                        CryptoProfile::HybridDefenseInDepth,
                        suite,
                        &epoch_anchor_keys,
                        sample_checkpoint_trust_policy(),
                        sample_key_set_epoch_policy(),
                    )?
                    .with_expected_observed_assurance_label(Some(AssuranceLabel::FullDiversity))
                ),
                &mut out,
                &mut err,
            ),
            MunioExitCode::PolicyRefused
        );
    assert!(
            String::from_utf8_lossy(&err).contains(
                "authenticated verification requires expected_trust_root when governance separation is enforced"
            )
        );

    // 4b. Non-genesis profile_epoch > 0 fails closed against bound profile_epoch (PolicyRefused).
    write_restricted_file(
        &tc_path,
        build_tc(
            "hybrid-defense-in-depth",
            suite.as_str(),
            Some(2),
            Some("full-diversity"),
            true,
            &gov_keys,
        )?
        .as_bytes(),
    )?;
    out.clear();
    err.clear();
    assert_eq!(
        run_os_with_context(
            &verify_args,
            Some(
                AnchorVerificationContext::new_with_epoch_trusted_keys(
                    &AlwaysAcceptVerifier,
                    anchor_id,
                    CryptoProfile::HybridDefenseInDepth,
                    suite,
                    &epoch_anchor_keys,
                    sample_checkpoint_trust_policy(),
                    sample_key_set_epoch_policy(),
                    &primary_binding,
                )?
                .with_expected_observed_assurance_label(Some(AssuranceLabel::FullDiversity))
            ),
            &mut out,
            &mut err,
        ),
        MunioExitCode::PolicyRefused
    );

    // 5. Key overlap between governance_trust_root.trusted_keys and anchor epoch_trusted_keys fails closed.
    write_restricted_file(
        &tc_path,
        build_tc(
            "hybrid-defense-in-depth",
            suite.as_str(),
            Some(0),
            None,
            true,
            &anchor_keys,
        )?
        .as_bytes(),
    )?;
    let overlap_cfg = load_trust_config(&tc_path)?;
    assert_eq!(
        validate_trust_config_keys(&overlap_cfg, true),
        Err(ApproverError::GovernanceKeyOverlap)
    );
    let mut empty_gov_cfg = load_trust_config(&tc_path)?;
    empty_gov_cfg.governance_keys.clear();
    empty_gov_cfg.governance_trust_root_keys.clear();
    empty_gov_cfg.governance_trust_root_binding = Some(primary_binding);
    assert!(matches!(
        validate_trust_config_keys(&empty_gov_cfg, true),
        Err(ApproverError::InvalidTrustConfig(
            "trust config must include governance keys when governance separation is enforced"
        ))
    ));

    // 5b. Matching key count with wrong algorithm order, or truncated key list matching prefix
    //     algorithms, in epoch_trusted_keys must both fail closed with InvalidTrustConfig.
    let mut swapped_cfg = load_trust_config(&tc_path)?;
    swapped_cfg.governance_keys.clone_from(&gov_keys);
    swapped_cfg.governance_trust_root_keys.clone_from(&gov_keys);
    swapped_cfg.governance_trust_root_binding = Some(primary_binding);
    swapped_cfg.epoch_trusted_keys[0].trusted_keys.reverse();
    assert!(matches!(
        validate_trust_config_keys(&swapped_cfg, true),
        Err(ApproverError::InvalidTrustConfig(
            "trust config epoch_trusted_keys must match suite component algorithms in exact order"
        ))
    ));
    swapped_cfg.epoch_trusted_keys[0].trusted_keys.reverse();
    swapped_cfg.epoch_trusted_keys[0].trusted_keys.truncate(1);
    assert!(matches!(
        validate_trust_config_keys(&swapped_cfg, true),
        Err(ApproverError::InvalidTrustConfig(
            "trust config epoch_trusted_keys must match suite component algorithms in exact order"
        ))
    ));

    // 6. Malformed extended trust-config fields fail closed.
    let gov_json = keys_to_json(&gov_keys).to_canonical_string()?;
    let anc_json = keys_to_json(&anchor_keys).to_canonical_string()?;
    let cp_prefix = "\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,";
    let ep_keys =
        format!("\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":{anc_json}}}],");
    let ep_fields = "\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,";
    for bad_ext in [
        format!(
            "{{{cp_prefix}{ep_keys}\"governance_keys\":{gov_json},{ep_fields}\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":-1,\"suite\":\"{}\"}}\n",
            suite.as_str(),
        ),
        format!(
            "{{{cp_prefix}{ep_keys}\"governance_keys\":{gov_json},{ep_fields}\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":\"1\",\"suite\":\"{}\"}}\n",
            suite.as_str(),
        ),
        format!(
            "{{{cp_prefix}{ep_keys}\"governance_keys\":{gov_json},{ep_fields}\"observed_assurance_label\":\"bogus\",\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
            suite.as_str(),
        ),
        format!(
            "{{{cp_prefix}{ep_keys}\"governance_keys\":{gov_json},{ep_fields}\"observed_assurance_label\":123,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
            suite.as_str(),
        ),
        format!(
            "{{{cp_prefix}{ep_keys}\"governance_keys\":{gov_json},\"governance_trust_root\":123,{ep_fields}\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
            suite.as_str(),
        ),
        format!(
            "{{{cp_prefix}{ep_keys}\"governance_keys\":{gov_json},\"governance_trust_root\":{{\"governance_suite\":\"mns2-ed25519-mldsa65-01\",\"root_epoch\":1,\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"g1\",\"public_key_hex\":\"aa\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"g2\",\"public_key_hex\":\"bb\"}}]}},{ep_fields}\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
            suite.as_str(),
        ),
        format!(
            "{{{cp_prefix}{ep_keys}\"governance_keys\":{gov_json},\"governance_trust_root\":{{}},{ep_fields}\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
            suite.as_str(),
        ),
        format!(
            "{{{cp_prefix}{ep_keys}\"governance_keys\":{gov_json},\"governance_trust_root\":{{\"governance_suite\":1,\"root_epoch\":1,\"trusted_keys\":[]}},{ep_fields}\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
            suite.as_str(),
        ),
        format!(
            "{{{cp_prefix}{ep_keys}\"governance_keys\":{gov_json},\"governance_trust_root\":{{\"governance_suite\":\"unknown-suite\",\"root_epoch\":1,\"trusted_keys\":[]}},{ep_fields}\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
            suite.as_str(),
        ),
        format!(
            "{{{cp_prefix}{ep_keys}\"governance_keys\":{gov_json},\"governance_trust_root\":{{\"governance_suite\":\"{}\",\"root_epoch\":\"1\",\"trusted_keys\":[]}},{ep_fields}\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
            suite.as_str(),
            suite.as_str(),
        ),
        format!(
            "{{{cp_prefix}{ep_keys}\"governance_keys\":{gov_json},\"governance_trust_root\":{{\"governance_suite\":\"{}\",\"root_epoch\":-1,\"trusted_keys\":[]}},{ep_fields}\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
            suite.as_str(),
            suite.as_str(),
        ),
        format!(
            "{{{cp_prefix}{ep_keys}\"governance_keys\":{gov_json},\"governance_trust_root\":{{\"governance_suite\":\"{}\",\"root_epoch\":1,\"trusted_keys\":123}},{ep_fields}\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
            suite.as_str(),
            suite.as_str(),
        ),
        format!(
            "{{{cp_prefix}{ep_keys}\"extra\":true,\"governance_keys\":{gov_json},{ep_fields}\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
            suite.as_str(),
        ),
        // Missing or malformed pinned checkpoint policy fields fail closed.
        format!(
            "{{{ep_keys}\"governance_keys\":{gov_json},\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
            suite.as_str(),
        ),
        format!(
            "{{\"checkpoint_role_id\":0,\"checkpoint_trust_root_id\":1,{ep_keys}\"governance_keys\":{gov_json},{ep_fields}\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
            suite.as_str(),
        ),
        format!(
            "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":0,{ep_keys}\"governance_keys\":{gov_json},{ep_fields}\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
            suite.as_str(),
        ),
        format!(
            "{{{cp_prefix}{ep_keys}\"governance_keys\":{gov_json},\"key_set_epoch_max\":1,\"key_set_epoch_min\":2,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
            suite.as_str(),
        ),
    ] {
        write_restricted_file(&tc_path, bad_ext.as_bytes())?;
        assert!(
            matches!(
                load_trust_config(&tc_path),
                Err(ApproverError::InvalidTrustConfig(_))
            ),
            "expected InvalidTrustConfig for {bad_ext:?}"
        );
    }
    Ok(())
}

#[test]
fn public_key_length_validation_covers_all_supported_algorithms() -> TestResult {
    for (alg, expected_len) in [
        ("ed25519", 32usize),
        ("ml-dsa-65", 1952usize),
        ("ml-dsa-87", 2592usize),
        ("slh-dsa-sha2-192s", 48usize),
        ("slh-dsa-sha2-256s", 64usize),
    ] {
        assert_eq!(expected_public_key_len(alg), Some(expected_len));
        let valid_hex = hex_repeat(0xab, expected_len);
        let JsonValue::Array(ok_entries) = parse_mcj1(&format!(
            "[{{\"algorithm\":\"{alg}\",\"key_id\":\"k-ok\",\"public_key_hex\":\"{valid_hex}\"}}]"
        ))
        .map_err(|_| ApproverError::CorruptPrincipalBinding("test json"))?
        else {
            return Err(ApproverError::CorruptPrincipalBinding("expected array").into());
        };
        let parsed = parse_key_list(&ok_entries, true)?;
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].public_key.len(), expected_len);

        for bad_len in [expected_len - 1, expected_len + 1] {
            let bad_hex = hex_repeat(0xcd, bad_len);
            let JsonValue::Array(bad_entries) = parse_mcj1(&format!(
                    "[{{\"algorithm\":\"{alg}\",\"key_id\":\"k-bad\",\"public_key_hex\":\"{bad_hex}\"}}]"
                ))
                .map_err(|_| ApproverError::CorruptPrincipalBinding("test json"))?
                else {
                    return Err(ApproverError::CorruptPrincipalBinding("expected array").into());
                };
            assert_eq!(
                parse_key_list(&bad_entries, true),
                Err(ApproverError::InvalidTrustConfig(
                    "trust config public_key_hex length does not match algorithm"
                ))
            );
        }
    }
    assert_eq!(expected_public_key_len("unknown-alg"), None);
    let JsonValue::Array(unknown_entries) = parse_mcj1(&format!(
        "[{{\"algorithm\":\"unknown-alg\",\"key_id\":\"k-u\",\"public_key_hex\":\"{}\"}}]",
        hex_repeat(0xee, 32)
    ))
    .map_err(|_| ApproverError::InvalidTrustConfig("test json"))?
    else {
        return Err(ApproverError::InvalidTrustConfig("expected array").into());
    };
    assert_eq!(
        parse_key_list(&unknown_entries, true),
        Err(ApproverError::InvalidTrustConfig(
            "trust config key specifies unsupported algorithm"
        ))
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn bootstrap_empty_governance_keys_and_equals_flag_syntax_and_subcommand_help() -> TestResult {
    let dir = TempDir::new("munio-approver-bootstrap-flags")?;
    let anchor_dir = dir.path().join("anchor-bootstrap");
    let anchor_str = anchor_dir.to_string_lossy().into_owned();
    let empty_gov_tc = dir.path().join("empty-gov-trust.json");
    let empty_gov_json = format!(
        "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"anc-1\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"anc-2\",\"public_key_hex\":\"{}\"}}]}}],\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n",
        test_pk_hex("ed25519", 0xaa),
        test_pk_hex("ml-dsa-65", 0x11),
        test_pk_hex("slh-dsa-sha2-192s", 0x55),
    );
    write_restricted_file(&empty_gov_tc, empty_gov_json.as_bytes())?;
    let empty_gov_str = empty_gov_tc.to_string_lossy().into_owned();

    // 1. Default `anchor init` rejects empty governance_keys / missing governance_trust_root
    //    (fail closed).
    let (code, out, _) = run_cli(&[
        "anchor",
        "init",
        &format!("--anchor-dir={anchor_str}"),
        "--principal=anchor:boot-01",
        "--exclude-principal=mgmt:01",
        &format!("--trust-config={empty_gov_str}"),
        "--output=json",
    ]);
    assert_eq!(code, MunioExitCode::ValidationError);
    assert!(out.contains("\"reason\":\"invalid_trust_config\""));
    assert!(out.contains("governance_trust_root"));
    assert!(!anchor_dir.exists());

    let full_tc = dir.path().join("full-trust.json");
    write_restricted_file(&full_tc, sample_trust_config_json().as_bytes())?;
    let full_tc_str = full_tc.to_string_lossy().into_owned();

    // 2. `--bootstrap-allow-empty-governance-keys` is compile-time gated behind the
    //    non-default `bootstrap-empty-governance` feature. Default builds fail closed with
    //    `PolicyRefused`; opt-in builds persist `governance_separation_enforced: false`.
    #[cfg(not(feature = "bootstrap-empty-governance"))]
    {
        let (code, out, _) = run_cli(&[
            "anchor",
            "init",
            &format!("--anchor-dir={anchor_str}"),
            "--principal=anchor:boot-01",
            "--exclude-principal=mgmt:01",
            &format!("--trust-config={empty_gov_str}"),
            "--bootstrap-allow-empty-governance-keys",
            "-o=json",
        ]);
        assert_eq!(code, MunioExitCode::PolicyRefused);
        assert!(out.contains("\"reason\":\"bootstrap_empty_governance_disabled\""));
        assert!(!anchor_dir.exists());
    }
    #[cfg(feature = "bootstrap-empty-governance")]
    {
        let (code, out, _) = run_cli(&[
            "anchor",
            "init",
            &format!("--anchor-dir={anchor_str}"),
            "--principal=anchor:boot-01",
            "--exclude-principal=mgmt:01",
            &format!("--trust-config={empty_gov_str}"),
            "--bootstrap-allow-empty-governance-keys",
            "-o=json",
        ]);
        assert_eq!(code, MunioExitCode::Ok);
        assert!(out.contains("\"governance_separation_enforced\":false"));
        let persisted = read_bound_principal_policy(&anchor_dir)?;
        assert!(!persisted.governance_separation_enforced());

        // 3. Re-init with identical bootstrap flag succeeds idempotently; re-init WITHOUT it
        //    fails with Conflict (`governance_separation_mismatch`).
        let (code, _, _) = run_cli(&[
            "anchor",
            "init",
            &format!("--anchor-dir={anchor_str}"),
            "--principal=anchor:boot-01",
            "--exclude-principal=mgmt:01",
            &format!("--trust-config={empty_gov_str}"),
            "--bootstrap-allow-empty-governance-keys",
        ]);
        assert_eq!(code, MunioExitCode::Ok);

        let (code, out, _) = run_cli(&[
            "anchor",
            "init",
            &format!("--anchor-dir={anchor_str}"),
            "--principal=anchor:boot-01",
            "--exclude-principal=mgmt:01",
            &format!("--trust-config={full_tc_str}"),
            "-o=json",
        ]);
        assert_eq!(code, MunioExitCode::Conflict);
        assert!(out.contains("\"reason\":\"governance_separation_mismatch\""));

        // 4. `anchor status` with `--flag=value` reflects `governance_separation_enforced=false`.
        let (code, out, _) = run_cli(&[
            "anchor",
            "status",
            &format!("--anchor-dir={anchor_str}"),
            "--output=text",
        ]);
        assert_eq!(code, MunioExitCode::Ok);
        assert!(out.contains("governance_separation_enforced=false"));
    }

    // 5. `verify-log` against a strict (default) anchor rejects empty governance_keys,
    //    while `verify-log` against the bootstrap anchor (when feature-enabled) allows empty
    //    governance_keys and proceeds past key validation to check the tenant log.
    let strict_dir = dir.path().join("anchor-strict");
    let strict_str = strict_dir.to_string_lossy().into_owned();
    assert_eq!(
        run_cli(&[
            "anchor",
            "init",
            &format!("--anchor-dir={strict_str}"),
            "--principal=anchor:strict-01",
            "--exclude-principal=mgmt:01",
            &format!("--trust-config={full_tc_str}"),
        ])
        .0,
        MunioExitCode::Ok
    );
    let tenant = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    assert_eq!(
        run_os_with_default_verifier(
            &[
                OsString::from("anchor"),
                OsString::from("verify-log"),
                OsString::from(format!("--anchor-dir={strict_str}")),
                OsString::from(format!("--tenant={tenant}")),
                OsString::from(format!("--trust-config={empty_gov_str}")),
                OsString::from("--no-rollback-check"),
                OsString::from("-o=json"),
            ],
            &AlwaysAcceptVerifier,
            &mut out_buf,
            &mut err_buf,
        ),
        MunioExitCode::ValidationError
    );
    let strict_verify_out = String::from_utf8_lossy(&out_buf);
    assert!(strict_verify_out.contains("\"reason\":\"invalid_trust_config\""));
    assert!(strict_verify_out.contains("governance_trust_root"));

    #[cfg(feature = "bootstrap-empty-governance")]
    {
        out_buf.clear();
        err_buf.clear();
        let bootstrap_ctx =
            AnchorVerificationContext::new_with_epoch_trusted_keys_bootstrap_without_trust_root(
                &AlwaysAcceptVerifier,
                read_anchor_id_from_dir(&anchor_dir)?,
                CryptoProfile::HybridDefenseInDepth,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                &[EpochTrustedKeys::new(1, sample_full_suite_bound_keys())],
                sample_checkpoint_trust_policy(),
                sample_key_set_epoch_policy(),
            )?;
        assert_eq!(
            run_os_with_context(
                &[
                    OsString::from("anchor"),
                    OsString::from("verify-log"),
                    OsString::from(format!("--anchor-dir={anchor_str}")),
                    OsString::from(format!("--tenant={tenant}")),
                    OsString::from(format!("--trust-config={empty_gov_str}")),
                    OsString::from("--no-rollback-check"),
                    OsString::from("-o=json"),
                ],
                Some(bootstrap_ctx),
                &mut out_buf,
                &mut err_buf,
            ),
            MunioExitCode::ValidationError
        );
        assert!(String::from_utf8_lossy(&out_buf).contains("\"reason\":\"tenant_log_missing\""));
    }

    // 6. Standalone help flags succeed with exit 0 across every standalone subcommand and
    //    advertise only backed standalone subcommands (no `verify-log` usage line, no `serve`,
    //    no exit code 8), while verifier-enabled help advertises `anchor verify-log` and still
    //    omits `serve`. Boolean flags with inline `=...` values and empty `--flag=` values
    //    fail closed.
    for help_args in [
        vec!["version", "--help"],
        vec!["version", "-h"],
        vec!["anchor", "--help"],
        vec!["anchor", "-h"],
        vec!["anchor", "help"],
        vec!["anchor", "init", "--help"],
        vec!["anchor", "status", "-h"],
        vec!["anchor", "inspect-log", "--help"],
    ] {
        let (code, out, err) = run_cli(&help_args);
        assert_eq!(code, MunioExitCode::Ok, "help failed for {help_args:?}");
        assert!(!out.is_empty());
        assert!(!out.contains("munio-approve anchor verify-log"));
        assert!(!out.contains("anchor serve"));
        assert!(!out.contains("cryptographic profile"));
        assert!(err.is_empty());
    }
    for verifier_help_args in [vec!["anchor", "--help"], vec!["anchor", "verify-log", "-h"]] {
        let (code, out, err) = run_cli_with_default_verifier(&verifier_help_args);
        assert_eq!(
            code,
            MunioExitCode::Ok,
            "verifier help failed for {verifier_help_args:?}"
        );
        assert!(out.contains("munio-approve anchor verify-log"));
        assert!(!out.contains("anchor serve"));
        assert!(!out.contains("cryptographic profile"));
        assert!(err.is_empty());
    }
    for bad_inline in [
        vec!["version", "--help=1"],
        vec!["version", "--output="],
        vec!["anchor", "init", "--anchor-dir="],
        vec!["anchor", "init", "--allow-no-excluded-principals=true"],
        vec![
            "anchor",
            "init",
            "--bootstrap-allow-empty-governance-keys=true",
        ],
        vec!["anchor", "status", "--anchor-dir="],
        vec!["anchor", "inspect-log", "--anchor-dir="],
    ] {
        assert_eq!(
            run_cli(&bad_inline).0,
            MunioExitCode::UsageError,
            "expected UsageError for {bad_inline:?}"
        );
    }
    for bad_verify_inline in [
        vec!["anchor", "verify-log", "--no-rollback-check=true"],
        vec![
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
            "--trust-config",
            &empty_gov_str,
            "--no-rollback-check",
            "--no-rollback-check",
        ],
    ] {
        assert_eq!(
            run_cli_with_default_verifier(&bad_verify_inline).0,
            MunioExitCode::UsageError,
            "expected UsageError for {bad_verify_inline:?}"
        );
    }

    // 7. Leading-dash path via `--anchor-dir=-weird` is parsed as a value (fails as missing dir,
    //    NOT missing flag value). Relative `-weird` cwd ancestor behavior is tested in
    //    `tests/approver_app_acceptance.rs` via child processes with controlled working dirs.
    let weird_path = dir.path().join("-weird-missing");
    let weird_name = weird_path.to_string_lossy().into_owned();
    let (code, _, err) = run_cli(&["anchor", "status", &format!("--anchor-dir={weird_name}")]);
    assert_eq!(code, MunioExitCode::NotFound);
    assert!(!err.contains("missing value"));

    Ok(())
}

#[test]
fn parse_bound_anchor_keys_and_principal_policy_reject_malformed_fields() -> TestResult {
    let valid_hash = hex_repeat(0xab, 64);
    let mk_entry = |alg: &str, kid: &str, hash: &str| {
        let mut m = BTreeMap::new();
        m.insert(
            String::from("algorithm"),
            JsonValue::String(String::from(alg)),
        );
        m.insert(String::from("key_id"), JsonValue::String(String::from(kid)));
        m.insert(
            String::from("public_key_sha512"),
            JsonValue::String(String::from(hash)),
        );
        JsonValue::Object(m)
    };

    // Non-object entry.
    assert!(matches!(
        parse_bound_anchor_keys(&[JsonValue::Int(1)]),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));

    // Wrong field count.
    let mut short_obj = BTreeMap::new();
    short_obj.insert(
        String::from("algorithm"),
        JsonValue::String(String::from("ed25519")),
    );
    short_obj.insert(
        String::from("key_id"),
        JsonValue::String(String::from("k0")),
    );
    assert!(matches!(
        parse_bound_anchor_keys(&[JsonValue::Object(short_obj)]),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));

    // Non-string algorithm, key_id, public_key_sha512.
    for bad_field in ["algorithm", "key_id", "public_key_sha512"] {
        let mut m = BTreeMap::new();
        m.insert(
            String::from("algorithm"),
            JsonValue::String(String::from("ed25519")),
        );
        m.insert(
            String::from("key_id"),
            JsonValue::String(String::from("k0")),
        );
        m.insert(
            String::from("public_key_sha512"),
            JsonValue::String(valid_hash.clone()),
        );
        m.insert(String::from(bad_field), JsonValue::Int(7));
        assert!(matches!(
            parse_bound_anchor_keys(&[JsonValue::Object(m)]),
            Err(ApproverError::CorruptPrincipalBinding(_))
        ));
    }

    // Duplicate (algorithm, key_id).
    let entry_a = mk_entry("ed25519", "k0", &valid_hash);
    let entry_a_dup = mk_entry("ed25519", "k0", &hex_repeat(0xcd, 64));
    assert!(matches!(
        parse_bound_anchor_keys(&[entry_a.clone(), entry_a_dup]),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));

    // Unsorted canonical order.
    let entry_b = mk_entry("ml-dsa-65", "k1", &valid_hash);
    assert!(matches!(
        parse_bound_anchor_keys(&[entry_b, entry_a]),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));

    // parse_principal_policy missing/non-string/invalid profile, suite & bound_checkpoint_policy.
    let valid_cp_json = sample_bound_checkpoint_policy().to_json_value()?;
    let valid_epoch_keys_json = JsonValue::Array(vec![JsonValue::Object(BTreeMap::from([
        (String::from("key_set_epoch"), JsonValue::Int(1)),
        (
            String::from("trusted_keys"),
            JsonValue::Array(vec![mk_entry("ed25519", "k0", &valid_hash)]),
        ),
    ]))]);
    let base_policy_map = || {
        let mut m = BTreeMap::new();
        m.insert(
            String::from("allow_empty_excluded_principals"),
            JsonValue::Bool(true),
        );
        m.insert(
            String::from("authority_principal"),
            JsonValue::String(String::from("anchor:approver-01")),
        );
        m.insert(
            String::from("bound_checkpoint_policy"),
            valid_cp_json.clone(),
        );
        m.insert(
            String::from("bound_epoch_anchor_keys"),
            valid_epoch_keys_json.clone(),
        );
        m.insert(
            String::from("bound_governance_keys"),
            JsonValue::Array(Vec::new()),
        );
        m.insert(String::from("bound_governance_trust_root"), JsonValue::Null);
        m.insert(
            String::from("excluded_principals"),
            JsonValue::Array(Vec::new()),
        );
        m.insert(
            String::from("governance_separation_enforced"),
            JsonValue::Bool(true),
        );
        m.insert(String::from("observed_assurance_label"), JsonValue::Null);
        m.insert(
            String::from("profile"),
            JsonValue::String(String::from("hybrid-defense-in-depth")),
        );
        m.insert(String::from("profile_epoch"), JsonValue::Int(0));
        m.insert(
            String::from("schema"),
            JsonValue::String(String::from(PRINCIPAL_SCHEMA)),
        );
        m.insert(
            String::from("suite"),
            JsonValue::String(String::from("mns3-ed25519-mldsa65-slh192s-01")),
        );
        m
    };
    for (field, bad_val) in [
        ("profile", JsonValue::Int(1)),
        (
            "profile",
            JsonValue::String(String::from("no-such-profile")),
        ),
        ("suite", JsonValue::Int(2)),
        ("suite", JsonValue::String(String::from("no-such-suite"))),
        ("bound_checkpoint_policy", JsonValue::Int(3)),
        (
            "bound_checkpoint_policy",
            JsonValue::Object(BTreeMap::new()),
        ),
    ] {
        let mut m = base_policy_map();
        m.insert(String::from(field), bad_val);
        let mut raw = JsonValue::Object(m).to_canonical_string()?;
        raw.push('\n');
        assert!(matches!(
            parse_principal_policy(&raw),
            Err(ApproverError::CorruptPrincipalBinding(_))
        ));
    }

    // BoundCheckpointPolicy and AnchorVerificationContext reject unpinned/unbounded/inverted
    // or out-of-range checkpoint policies independently.
    let max_safe = u64::try_from(MCJ1_MAX_SAFE_INT)?;
    assert_eq!(
        BoundCheckpointPolicy::new(1, 2, 3, 5)?.key_set_epoch_policy(),
        KeySetEpochPolicy::Range {
            min_epoch: 3,
            max_epoch: 5,
        }
    );
    assert_eq!(
        BoundCheckpointPolicy::new(1, 2, 3, 3)?.key_set_epoch_policy(),
        KeySetEpochPolicy::Exact(3)
    );
    assert_eq!(
        BoundCheckpointPolicy::new(1, 2, 3, 5)?.checkpoint_trust_policy(),
        CheckpointTrustPolicy::Pinned(CheckpointTrustBinding {
            trust_root_id: 1,
            role_id: 2,
        })
    );
    for bad_cp in [
        BoundCheckpointPolicy::new(0, 1, 1, 1),
        BoundCheckpointPolicy::new(1, 0, 1, 1),
        BoundCheckpointPolicy::new(max_safe + 1, 1, 1, 1),
        BoundCheckpointPolicy::new(1, max_safe + 1, 1, 1),
        BoundCheckpointPolicy::new(1, 1, 2, 1),
        BoundCheckpointPolicy::new(1, 1, 1, max_safe + 1),
        BoundCheckpointPolicy::from_policies(
            CheckpointTrustPolicy::ConsistentChainOnly,
            sample_key_set_epoch_policy(),
        ),
        BoundCheckpointPolicy::from_policies(
            sample_checkpoint_trust_policy(),
            KeySetEpochPolicy::Range {
                min_epoch: 1,
                max_epoch: u64::MAX,
            },
        ),
    ] {
        assert!(matches!(
            bad_cp,
            Err(ApproverError::InvalidCheckpointPolicy(_))
        ));
    }

    // BoundCheckpointPolicy::from_json_value rejects malformed objects and out-of-range fields.
    for bad_json in [
        JsonValue::Null,
        JsonValue::Object(BTreeMap::new()),
        {
            let mut m = BTreeMap::new();
            m.insert(String::from("trust_root_id"), JsonValue::Int(0));
            m.insert(String::from("role_id"), JsonValue::Int(1));
            m.insert(String::from("key_set_epoch_min"), JsonValue::Int(1));
            m.insert(String::from("key_set_epoch_max"), JsonValue::Int(1));
            JsonValue::Object(m)
        },
        {
            let mut m = BTreeMap::new();
            m.insert(String::from("trust_root_id"), JsonValue::Int(-1));
            m.insert(String::from("role_id"), JsonValue::Int(1));
            m.insert(String::from("key_set_epoch_min"), JsonValue::Int(1));
            m.insert(String::from("key_set_epoch_max"), JsonValue::Int(1));
            JsonValue::Object(m)
        },
        {
            let mut m = BTreeMap::new();
            m.insert(
                String::from("trust_root_id"),
                JsonValue::Int(MCJ1_MAX_SAFE_INT + 1),
            );
            m.insert(String::from("role_id"), JsonValue::Int(1));
            m.insert(String::from("key_set_epoch_min"), JsonValue::Int(1));
            m.insert(String::from("key_set_epoch_max"), JsonValue::Int(1));
            JsonValue::Object(m)
        },
        {
            let mut m = BTreeMap::new();
            m.insert(
                String::from("trust_root_id"),
                JsonValue::String(String::from("1")),
            );
            m.insert(String::from("role_id"), JsonValue::Int(1));
            m.insert(String::from("key_set_epoch_min"), JsonValue::Int(1));
            m.insert(String::from("key_set_epoch_max"), JsonValue::Int(1));
            JsonValue::Object(m)
        },
    ] {
        assert!(matches!(
            BoundCheckpointPolicy::from_json_value(&bad_json),
            Err(ApproverError::CorruptPrincipalBinding(_))
        ));
    }

    // AnchorVerificationContext::new and setters fail closed on unpinned, unbounded, or
    // empty-key inputs.
    let valid_bound_keys = vec![BoundAnchorKey::from_trusted_key(&sample_single_bound_key())?];
    let sample_root = sample_governance_trust_root_binding()?;
    assert!(matches!(
        AnchorVerificationContext::new(
            &AlwaysAcceptVerifier,
            sample_anchor_id()?,
            CryptoProfile::HybridDefenseInDepth,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            vec![(1, valid_bound_keys.clone())],
            CheckpointTrustPolicy::ConsistentChainOnly,
            sample_key_set_epoch_policy(),
            &sample_root,
        ),
        Err(ApproverError::InvalidCheckpointPolicy(_))
    ));
    assert!(matches!(
        AnchorVerificationContext::new(
            &AlwaysAcceptVerifier,
            sample_anchor_id()?,
            CryptoProfile::HybridDefenseInDepth,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            vec![(1, valid_bound_keys.clone())],
            sample_checkpoint_trust_policy(),
            KeySetEpochPolicy::Range {
                min_epoch: 1,
                max_epoch: u64::MAX,
            },
            &sample_root,
        ),
        Err(ApproverError::InvalidCheckpointPolicy(_))
    ));
    assert!(matches!(
        AnchorVerificationContext::new(
            &AlwaysAcceptVerifier,
            sample_anchor_id()?,
            CryptoProfile::HybridDefenseInDepth,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            Vec::<(u64, Vec<BoundAnchorKey>)>::new(),
            sample_checkpoint_trust_policy(),
            sample_key_set_epoch_policy(),
            &sample_root,
        ),
        Err(ApproverError::InvalidVerificationContext(_))
    ));
    let ok_ctx = AnchorVerificationContext::new(
        &AlwaysAcceptVerifier,
        sample_anchor_id()?,
        CryptoProfile::HybridDefenseInDepth,
        SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
        vec![(1, valid_bound_keys)],
        sample_checkpoint_trust_policy(),
        sample_key_set_epoch_policy(),
        &sample_root,
    )?;
    assert_eq!(ok_ctx.expected_anchor_id(), sample_anchor_id()?);
    assert_eq!(
        ok_ctx.expected_profile(),
        CryptoProfile::HybridDefenseInDepth
    );
    assert_eq!(
        ok_ctx.expected_suite(),
        SignatureSuite::Mns3Ed25519MlDsa65Slh192s
    );
    assert_eq!(ok_ctx.expected_profile_epoch(), 0);
    assert_eq!(ok_ctx.expected_observed_assurance_label(), None);
    assert_eq!(ok_ctx.expected_epoch_anchor_keys().len(), 1);
    assert!(matches!(
        ok_ctx
            .clone()
            .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly),
        Err(ApproverError::InvalidCheckpointPolicy(_))
    ));
    assert!(matches!(
        ok_ctx.with_key_set_epoch_policy(KeySetEpochPolicy::Range {
            min_epoch: 5,
            max_epoch: 3,
        }),
        Err(ApproverError::InvalidCheckpointPolicy(_))
    ));

    Ok(())
}

#[cfg(unix)]
#[test]
fn cli_help_flag_rejections_status_text_and_invalid_trust_root() -> TestResult {
    use munio_trust_anchor::{
        AnchorAuthorityConfig, AnchorTailAuthenticator, AnchoredFloorRecord, FileAnchorAuthority,
        FileTenantHighWaterStore, GENESIS_PREV_DIGEST,
    };
    use std::os::unix::ffi::OsStringExt as _;

    let dir = TempDir::new("approver-cli-edge-cov")?;
    let anchor_dir = dir.path().join("anchor");
    let tc_path = dir.path().join("trust.json");
    write_restricted_file(&tc_path, sample_trust_config_json().as_bytes())?;
    let anchor_str = anchor_dir.to_string_lossy().into_owned();
    let tc_str = tc_path.to_string_lossy().into_owned();

    // Extra arg after `anchor help` and inline `--help=1` on each subcommand.
    for bad_help in [
        vec!["anchor", "help", "extra"],
        vec!["anchor", "init", "--help=1"],
        vec!["anchor", "status", "--help=1"],
        vec!["anchor", "inspect-log", "--help=1"],
    ] {
        assert_eq!(
            run_cli(&bad_help).0,
            MunioExitCode::UsageError,
            "expected UsageError for {bad_help:?}"
        );
    }
    assert_eq!(
        run_cli_with_default_verifier(&["anchor", "verify-log", "--help=1"]).0,
        MunioExitCode::UsageError
    );

    // Non-UTF-8 flag name before `=` triggers usage_error cleanly.
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let non_utf8_flag = OsString::from_vec(vec![b'-', b'-', 0xff, b'=', b'1']);
    assert_eq!(
        run_os_with_context(
            &[
                OsString::from("anchor"),
                OsString::from("status"),
                non_utf8_flag
            ],
            None,
            &mut out_buf,
            &mut err_buf,
        ),
        MunioExitCode::UsageError
    );
    assert!(String::from_utf8_lossy(&err_buf).contains("non-UTF-8 argument"));

    // Duplicate --exclude-principal fails closed with UsageError.
    assert_eq!(
        run_cli(&[
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "anchor:approver-01",
            "--exclude-principal",
            "mgmt:repository-01",
            "--exclude-principal",
            "mgmt:repository-01",
            "--trust-config",
            &tc_str,
        ])
        .0,
        MunioExitCode::UsageError
    );

    // Initialize anchor directory cleanly.
    assert_eq!(
        run_cli(&[
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "anchor:approver-01",
            "--exclude-principal",
            "mgmt:repository-01",
            "--trust-config",
            &tc_str,
        ])
        .0,
        MunioExitCode::Ok
    );

    // status, inspect-log, and verify-log validate `--tenant` BEFORE touching `--anchor-dir`,
    // returning UsageError (`invalid --tenant`) even when `--anchor-dir` does not exist.
    let missing_anchor_str = dir.path().join("does-not-exist").display().to_string();
    for args in [
        vec![
            "anchor",
            "status",
            "--anchor-dir",
            missing_anchor_str.as_str(),
            "--tenant",
            "INVALID TENANT!!",
        ],
        vec![
            "anchor",
            "inspect-log",
            "--anchor-dir",
            missing_anchor_str.as_str(),
            "--tenant",
            "INVALID TENANT!!",
        ],
    ] {
        let (code, _, err) = run_cli(&args);
        assert_eq!(code, MunioExitCode::UsageError, "args={args:?}");
        assert!(
            err.contains("invalid --tenant"),
            "expected invalid --tenant for {args:?}, got {err:?}"
        );
    }
    let (code, _, err) = run_cli_with_default_verifier(&[
        "anchor",
        "verify-log",
        "--anchor-dir",
        missing_anchor_str.as_str(),
        "--tenant",
        "INVALID TENANT!!",
        "--trust-config",
        tc_str.as_str(),
        "--no-rollback-check",
    ]);
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(err.contains("invalid --tenant"));

    // status in text mode with an empty tenant log (log_present=true, latest=None),
    // while inspect-log fails closed on an existing 0-byte tenant log with `tenant_log_empty`.
    let tenant_empty = "01950000-0000-7000-8000-000000000088";
    let empty_log = anchor_dir
        .join("tenants")
        .join(format!("{tenant_empty}.anchor.log"));
    write_restricted_file(&empty_log, b"")?;
    let (code, out, err) = run_cli(&[
        "anchor",
        "status",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        tenant_empty,
    ]);
    assert_eq!(code, MunioExitCode::Ok);
    assert!(err.is_empty());
    assert!(out.contains("log_present=true entries=0 authenticated=false"));

    let (code_insp_txt, _, err_insp_txt) = run_cli(&[
        "anchor",
        "inspect-log",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        tenant_empty,
    ]);
    assert_eq!(code_insp_txt, MunioExitCode::ValidationError);
    assert!(err_insp_txt.contains("tenant anchor log is empty"));

    let (code_insp_json, out_insp_json, _) = run_cli(&[
        "anchor",
        "inspect-log",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        tenant_empty,
        "-o",
        "json",
    ]);
    assert_eq!(code_insp_json, MunioExitCode::ValidationError);
    assert!(out_insp_json.contains("\"reason\":\"tenant_log_empty\""));
    fs::remove_file(&empty_log)?;

    // status in text mode with a non-empty tenant log (log_present=true, latest=Some).
    let tenant_pop = "01950000-0000-7000-8000-000000000089";
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let trusted = sample_full_suite_bound_keys();
    let signing: Vec<munio_custody::sign::SigningComponentKey> = trusted
        .iter()
        .map(|k| munio_custody::sign::SigningComponentKey {
            algorithm: k.algorithm.clone(),
            key_id: k.key_id.clone(),
            secret_key: munio_custody::secret::SecretVec::new(vec![0x11u8; 32]),
        })
        .collect();
    let auth_hw_dir = dir.path().join("authority-hw");
    let hw_store = std::sync::Arc::new(FileTenantHighWaterStore::create(&auth_hw_dir)?);
    let auth_cfg = AnchorAuthorityConfig::new(suite, signing)
        .with_high_water_store(hw_store)
        .with_excluded_governance_keys(vec![TrustedComponentKey {
            algorithm: String::from("ed25519"),
            key_id: String::from("gov-0"),
            public_key: test_pk_bytes("ed25519", 0x00),
        }])
        .with_tail_authenticator(
            AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, trusted)],
                std::sync::Arc::new(AlwaysAcceptVerifier),
            )
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
        );
    let mut authority = FileAnchorAuthority::open(&anchor_dir, auth_cfg, AlwaysAcceptSigner)?;
    let _ = authority.append_checkpoint(AnchoredFloorRecord {
        tenant_id: TenantId::parse(tenant_pop)?,
        trust_root_id: 1,
        role_id: 1,
        sequence: 1,
        floors: munio_kernel::trust::FloorVector {
            trust_floor: 1,
            revocation_epoch: 1,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 1,
        state_digest: Sha512Digest::from_bytes([0x42; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    })?;
    let (code, out, err) = run_cli(&[
        "anchor",
        "status",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        tenant_pop,
    ]);
    assert_eq!(code, MunioExitCode::Ok);
    assert!(err.is_empty());
    assert!(out.contains("log_present=true entries=1 latest_sequence=1"));

    // load_trust_config rejects a governance_trust_root whose keys do not satisfy its suite.
    let bad_root_tc = dir.path().join("bad-root-trust.json");
    let bad_root_json = format!(
        "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"anc-1\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"anc-2\",\"public_key_hex\":\"{}\"}}]}}],\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"gov-0\",\"public_key_hex\":\"{}\"}}],\"governance_trust_root\":{{\"governance_suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"root_epoch\":0,\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"root-0\",\"public_key_hex\":\"{}\"}}]}},\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n",
        test_pk_hex("ed25519", 0xaa),
        test_pk_hex("ml-dsa-65", 0x11),
        test_pk_hex("slh-dsa-sha2-192s", 0x55),
        test_pk_hex("ed25519", 0x00),
        test_pk_hex("ed25519", 0x99),
    );
    write_restricted_file(&bad_root_tc, bad_root_json.as_bytes())?;
    assert!(matches!(
        load_trust_config(&bad_root_tc),
        Err(ApproverError::InvalidTrustConfig(msg))
            if msg.contains("failed governance trust-root validation")
    ));

    // Inline `--output=json` and `--output=text` error formatting.
    let (code_json_eq, out_json_eq, err_json_eq) = run_cli(&[
        "anchor",
        "inspect-log",
        "--output=json",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        "INVALID TENANT!!",
    ]);
    assert_eq!(code_json_eq, MunioExitCode::UsageError);
    assert!(err_json_eq.is_empty());
    assert!(out_json_eq.trim_start().starts_with('{'));
    assert!(out_json_eq.contains("\"error\""));
    assert!(out_json_eq.contains("\"reason\":\"invalid_tenant\""));

    let (code_text_eq, out_text_eq, err_text_eq) = run_cli(&[
        "anchor",
        "inspect-log",
        "--output=text",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        "INVALID TENANT!!",
    ]);
    assert_eq!(code_text_eq, MunioExitCode::UsageError);
    assert!(out_text_eq.is_empty());
    assert!(!err_text_eq.trim_start().starts_with('{'));
    assert!(err_text_eq.contains("invalid --tenant"));

    // Early-parse CLI errors (unknown command) route through `requested_output_format`.
    let (code_early_json, out_early_json, err_early_json) =
        run_cli(&["bogus-command", "--output=json"]);
    assert_eq!(code_early_json, MunioExitCode::UsageError);
    assert!(err_early_json.is_empty());
    assert!(out_early_json.trim_start().starts_with('{'));
    assert!(out_early_json.contains("unknown command"));

    let (code_early_short_json, out_early_short_json, err_early_short_json) =
        run_cli(&["bogus-command", "-o=json"]);
    assert_eq!(code_early_short_json, MunioExitCode::UsageError);
    assert!(err_early_short_json.is_empty());
    assert!(out_early_short_json.trim_start().starts_with('{'));
    assert!(out_early_short_json.contains("unknown command"));

    let (code_early_text, out_early_text, err_early_text) =
        run_cli(&["bogus-command", "--output=text"]);
    assert_eq!(code_early_text, MunioExitCode::UsageError);
    assert!(out_early_text.is_empty());
    assert!(!err_early_text.trim_start().starts_with('{'));
    assert!(err_early_text.contains("unknown command"));

    assert_eq!(
        requested_output_format(&[OsString::from("--output=json")]),
        OutputFormat::Json
    );
    assert_eq!(
        requested_output_format(&[OsString::from("-o=json")]),
        OutputFormat::Json
    );
    assert_eq!(
        requested_output_format(&[OsString::from("--output=text")]),
        OutputFormat::Text
    );
    assert_eq!(
        requested_output_format(&[OsString::from("-o=text")]),
        OutputFormat::Text
    );

    // Single-link (`nlink == 1`) principal file must not be classified as a recoverable
    // hard-link alias even though zero staging aliases equals `nlink - 1`.
    let pinned_anchor = TrustedDirHandle::open_existing(&anchor_dir)
        .map_err(|err| ApproverError::Io(err.to_string()))?;
    assert!(!is_recoverable_principal_hard_link(
        pinned_anchor.as_read_handle()
    ));

    Ok(())
}

#[cfg(unix)]
#[test]
fn bind_anchor_principal_refuses_preexisting_tenant_logs_without_principal_binding() -> TestResult {
    let dir = TempDir::new("munio-approver-preexisting-tenants")?;
    let anchor_dir = dir.path().join("anchor");
    munio_trust_anchor::initialize_anchor_dir(&anchor_dir)?;
    let preexisting_log = anchor_dir
        .join("tenants")
        .join("0193a8b2-7c4d-7e01-8a9b-0123456789f0.anchor.log");
    write_restricted_file(&preexisting_log, b"preexisting-unowned-entry\n")?;

    let cfg = ApproverPrincipalConfig::new(pid("anchor:late-bind")?, [pid("mgmt:01")?])?
        .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(
            1,
            vec![sample_single_bound_key()],
        )])?
        .with_bound_trusted_governance_keys(&[sample_single_bound_governance_key()])?
        .with_bound_governance_trust_root(sample_bound_governance_trust_root()?)
        .with_bound_crypto_policy(
            CryptoProfile::HybridDefenseInDepth,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
        )
        .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;
    assert_eq!(
        bind_anchor_principal(&anchor_dir, &cfg),
        Err(ApproverError::CorruptPrincipalBinding(
            "cannot bind principal to anchor directory that already contains tenant logs"
        ))
    );
    assert!(!anchor_dir.join(APPROVER_PRINCIPAL_FILE).exists());

    // Removing the pre-existing tenant file allows initial binding to proceed cleanly, and
    // subsequent idempotent re-bind succeeds even after tenant logs are populated.
    fs::remove_file(&preexisting_log)?;
    assert_eq!(
        bind_anchor_principal(&anchor_dir, &cfg)?,
        pid("anchor:late-bind")?
    );
    write_restricted_file(&preexisting_log, b"post-bind-entry\n")?;
    assert_eq!(
        bind_anchor_principal(&anchor_dir, &cfg)?,
        pid("anchor:late-bind")?
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn bound_governance_keys_and_trust_root_enforce_end_to_end_immutability() -> TestResult {
    let dir = TempDir::new("munio-approver-bound-gov")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let anchor_keys = sample_full_suite_bound_keys();
    let gov_key_0 = sample_single_bound_governance_key();
    let gov_key_1 = TrustedComponentKey {
        algorithm: String::from("ml-dsa-65"),
        key_id: String::from("gov-1"),
        public_key: test_pk_bytes("ml-dsa-65", 0x44),
    };
    let gov_key_2 = TrustedComponentKey {
        algorithm: String::from("slh-dsa-sha2-192s"),
        key_id: String::from("gov-2"),
        public_key: test_pk_bytes("slh-dsa-sha2-192s", 0x55),
    };
    let gov_key_0_conflict = TrustedComponentKey {
        algorithm: String::from("ed25519"),
        key_id: String::from("gov-0"),
        public_key: test_pk_bytes("ed25519", 0xff),
    };

    // 1. Domain separation between BoundAnchorKey and BoundGovernanceKey.
    let as_anchor = BoundAnchorKey::from_trusted_key(&gov_key_0)?;
    let as_gov = BoundGovernanceKey::from_trusted_key(&gov_key_0)?;
    assert_ne!(as_anchor.public_key_sha512, as_gov.public_key_sha512);
    let split_left = BoundGovernanceKey::from_trusted_key(&TrustedComponentKey {
        algorithm: String::from("ed25519a"),
        key_id: String::from("bc"),
        public_key: vec![0x01],
    })?;
    let split_right = BoundGovernanceKey::from_trusted_key(&TrustedComponentKey {
        algorithm: String::from("ed25519"),
        key_id: String::from("abc"),
        public_key: vec![0x01],
    })?;
    assert_ne!(split_left.public_key_sha512, split_right.public_key_sha512);

    // 2. Identical duplicate governance keys deduplicate cleanly, whereas conflicting
    //    public keys under the same (algorithm, key_id) fail closed.
    let base_cfg = ApproverPrincipalConfig::new(pid("anchor:gov-01")?, [pid("mgmt:gov-01")?])?
        .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, anchor_keys.clone())])?
        .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
        .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;
    assert!(base_cfg.bound_governance_keys().is_empty());
    assert_eq!(base_cfg.bound_governance_trust_root(), None);
    assert_eq!(
        base_cfg.verify_governance_keys(std::slice::from_ref(&gov_key_0)),
        Err(ApproverError::UnboundGovernanceKeys)
    );
    assert_eq!(
        base_cfg
            .clone()
            .with_bound_trusted_governance_keys(&[gov_key_0.clone(), gov_key_0_conflict.clone()]),
        Err(ApproverError::CorruptPrincipalBinding(
            "bound_governance_keys contains conflicting fingerprints for duplicate (algorithm, key_id)"
        ))
    );
    let dedup_cfg = base_cfg
        .clone()
        .with_bound_trusted_governance_keys(&[gov_key_0.clone(), gov_key_0.clone()])?;
    assert_eq!(dedup_cfg.bound_governance_keys().len(), 1);
    assert!(
        dedup_cfg
            .verify_governance_keys(&[gov_key_0.clone(), gov_key_0.clone()])
            .is_ok()
    );
    assert_eq!(
        dedup_cfg.verify_governance_keys(&[gov_key_0.clone(), gov_key_0_conflict.clone()]),
        Err(ApproverError::CorruptPrincipalBinding(
            "governance_keys contains conflicting fingerprints for duplicate (algorithm, key_id)"
        ))
    );
    assert_eq!(
        dedup_cfg.verify_governance_keys(std::slice::from_ref(&gov_key_0_conflict)),
        Err(ApproverError::TrustConfigGovernanceKeyMismatch)
    );

    // 3. Parse/validate BoundGovernanceTrustRoot malformed matrix.
    let valid_root_hex = hex_repeat(0xab, 64);
    assert_eq!(
        BoundGovernanceTrustRoot::from_json_value(&JsonValue::Null)?,
        None
    );
    for bad_root in [
        JsonValue::Int(1),
        JsonValue::Object(BTreeMap::new()),
        {
            let mut m = BTreeMap::new();
            m.insert(String::from("keyset_digest"), JsonValue::Int(1));
            m.insert(String::from("root_epoch"), JsonValue::Int(1));
            JsonValue::Object(m)
        },
        {
            let mut m = BTreeMap::new();
            m.insert(
                String::from("keyset_digest"),
                JsonValue::String(String::from("not-hex")),
            );
            m.insert(String::from("root_epoch"), JsonValue::Int(1));
            JsonValue::Object(m)
        },
        {
            let mut m = BTreeMap::new();
            m.insert(
                String::from("keyset_digest"),
                JsonValue::String(valid_root_hex.clone()),
            );
            m.insert(
                String::from("root_epoch"),
                JsonValue::String(String::from("1")),
            );
            JsonValue::Object(m)
        },
        {
            let mut m = BTreeMap::new();
            m.insert(
                String::from("keyset_digest"),
                JsonValue::String(valid_root_hex.clone()),
            );
            m.insert(String::from("root_epoch"), JsonValue::Int(-1));
            JsonValue::Object(m)
        },
        {
            let mut m = BTreeMap::new();
            m.insert(
                String::from("keyset_digest"),
                JsonValue::String(valid_root_hex.clone()),
            );
            m.insert(
                String::from("root_epoch"),
                JsonValue::Int(MCJ1_MAX_SAFE_INT + 1),
            );
            JsonValue::Object(m)
        },
        {
            let mut m = BTreeMap::new();
            m.insert(
                String::from("keyset_digest"),
                JsonValue::String(valid_root_hex.clone()),
            );
            m.insert(String::from("root_epoch"), JsonValue::Int(1));
            m.insert(String::from("extra"), JsonValue::Bool(true));
            JsonValue::Object(m)
        },
    ] {
        assert!(
            matches!(
                BoundGovernanceTrustRoot::from_json_value(&bad_root),
                Err(ApproverError::CorruptPrincipalBinding(_))
            ),
            "expected CorruptPrincipalBinding for {bad_root:?}"
        );
    }
    let mut ok_root_map = BTreeMap::new();
    ok_root_map.insert(
        String::from("keyset_digest"),
        JsonValue::String(valid_root_hex),
    );
    ok_root_map.insert(String::from("root_epoch"), JsonValue::Int(7));
    let parsed_root = BoundGovernanceTrustRoot::from_json_value(&JsonValue::Object(ok_root_map))?;
    assert_eq!(parsed_root.as_ref().map(|r| r.root_epoch), Some(7));

    // 4. Re-bind rejects mismatched governance keys and mismatched governance trust root;
    //    ApproverAnchorHost::open rejects mismatched governance keys and trust root before
    //    touching disk.
    let gov_suite_keys = vec![gov_key_0.clone(), gov_key_1.clone(), gov_key_2.clone()];
    let reg1 =
        GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
            root_epoch: 1,
            governance_suite: suite,
            trusted_keys: gov_suite_keys.clone(),
        }])?;
    let reg2 =
        GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
            root_epoch: 2,
            governance_suite: suite,
            trusted_keys: gov_suite_keys.clone(),
        }])?;
    let binding1 = reg1.active_root().binding();
    let binding2 = reg2.active_root().binding();
    let bound_root_1 = BoundGovernanceTrustRoot::from_binding(&binding1);
    let bound_root_2 = BoundGovernanceTrustRoot::from_binding(&binding2);

    let anchor_dir = dir.path().join("anchor-bound-gov");
    let cfg_with_root = base_cfg
        .clone()
        .with_bound_trusted_governance_keys(&gov_suite_keys)?
        .with_bound_governance_trust_root(bound_root_1);
    assert_eq!(
        bind_anchor_principal(&anchor_dir, &cfg_with_root)?,
        pid("anchor:gov-01")?
    );
    let loaded = read_bound_principal_policy(&anchor_dir)?;
    assert_eq!(loaded.bound_governance_trust_root(), Some(&bound_root_1));
    assert_eq!(loaded.bound_governance_keys().len(), 3);

    // Re-bind with different governance keys fails with BoundGovernanceKeysMismatch.
    let cfg_diff_gov = base_cfg
        .clone()
        .with_bound_trusted_governance_keys(std::slice::from_ref(&gov_key_0))?
        .with_bound_governance_trust_root(bound_root_1);
    assert_eq!(
        bind_anchor_principal(&anchor_dir, &cfg_diff_gov),
        Err(ApproverError::BoundGovernanceKeysMismatch {
            bound_count: 3,
            requested_count: 1,
        })
    );

    // Re-bind with different or omitted governance trust root fails with
    // BoundGovernanceTrustRootMismatch.
    let cfg_diff_root = base_cfg
        .clone()
        .with_bound_trusted_governance_keys(&gov_suite_keys)?
        .with_bound_governance_trust_root(bound_root_2);
    assert_eq!(
        bind_anchor_principal(&anchor_dir, &cfg_diff_root),
        Err(ApproverError::BoundGovernanceTrustRootMismatch)
    );
    // Re-bind with omitted governance trust root fails closed with UnboundGovernanceTrustRoot
    // when governance separation is enforced.
    let cfg_no_root = base_cfg
        .clone()
        .with_bound_trusted_governance_keys(&gov_suite_keys)?;
    assert_eq!(
        bind_anchor_principal(&anchor_dir, &cfg_no_root),
        Err(ApproverError::UnboundGovernanceTrustRoot)
    );

    // ApproverAnchorHost::open rejects substituted governance keys or mismatched trust root
    // before creating disk state.
    let make_signing_keys = || -> Vec<munio_custody::sign::SigningComponentKey> {
        anchor_keys
            .iter()
            .map(|k| munio_custody::sign::SigningComponentKey {
                algorithm: k.algorithm.clone(),
                key_id: k.key_id.clone(),
                secret_key: munio_custody::secret::SecretVec::new(vec![0x11u8; 32]),
            })
            .collect()
    };
    let hw_store: std::sync::Arc<dyn munio_trust_anchor::TenantHighWaterStore> =
        std::sync::Arc::new(FileTenantHighWaterStore::create(dir.path().join("hw"))?);
    let host_bad_gov = dir.path().join("host-bad-gov");
    assert_eq!(
        ApproverAnchorHost::open(
            &host_bad_gov,
            cfg_with_root.clone(),
            AnchorAuthorityConfig::new(suite, make_signing_keys())
                .with_high_water_store(std::sync::Arc::clone(&hw_store))
                .with_excluded_governance_keys(vec![gov_key_0_conflict])
                .with_tail_authenticator(
                    munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                        vec![EpochTrustedKeys::new(1, anchor_keys.clone())],
                        std::sync::Arc::new(AlwaysAcceptVerifier),
                    )
                    .with_expected_trust_root(binding1)
                    .with_checkpoint_trust_binding(1, 1)
                    .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
                ),
            AlwaysAcceptSigner,
        )
        .err(),
        Some(ApproverError::TrustConfigGovernanceKeyMismatch)
    );
    assert!(!host_bad_gov.exists());

    let host_bad_root = dir.path().join("host-bad-root");
    assert_eq!(
        ApproverAnchorHost::open(
            &host_bad_root,
            cfg_with_root.clone(),
            AnchorAuthorityConfig::new(suite, make_signing_keys())
                .with_high_water_store(std::sync::Arc::clone(&hw_store))
                .with_excluded_governance_keys(gov_suite_keys.clone())
                .with_tail_authenticator(
                    munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                        vec![EpochTrustedKeys::new(1, anchor_keys.clone())],
                        std::sync::Arc::new(AlwaysAcceptVerifier),
                    )
                    .with_expected_trust_root(binding2)
                    .with_checkpoint_trust_binding(1, 1)
                    .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
                ),
            AlwaysAcceptSigner,
        )
        .err(),
        Some(ApproverError::TrustConfigGovernanceTrustRootMismatch)
    );
    assert!(!host_bad_root.exists());

    // 5. verify-log rejects substituted governance keys and rejects unexpected host
    //    expected_trust_root when the anchor bound None.
    let no_root_dir = dir.path().join("anchor-no-root");
    let no_root_str = no_root_dir.to_string_lossy().into_owned();
    let tc_base = dir.path().join("tc-base.json");
    write_restricted_file(&tc_base, sample_trust_config_json().as_bytes())?;
    let tc_base_str = tc_base.to_string_lossy().into_owned();
    assert_eq!(
        run_cli(&[
            "anchor",
            "init",
            "--anchor-dir",
            &no_root_str,
            "--principal",
            "anchor:no-root-1",
            "--exclude-principal",
            "mgmt:01",
            "--trust-config",
            &tc_base_str,
        ])
        .0,
        MunioExitCode::Ok
    );
    let tc_swapped_gov = dir.path().join("tc-swapped-gov.json");
    let swapped_json = sample_trust_config_json().replace("gov-0", "attacker-gov-0");
    write_restricted_file(&tc_swapped_gov, swapped_json.as_bytes())?;
    let tc_swapped_str = tc_swapped_gov.to_string_lossy().into_owned();
    let tenant = "0193a8b2-7c4d-7e01-8a9b-0123456789f1";
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    assert_eq!(
        run_os_with_default_verifier(
            &[
                OsString::from("anchor"),
                OsString::from("verify-log"),
                OsString::from("--anchor-dir"),
                OsString::from(&no_root_str),
                OsString::from("--tenant"),
                OsString::from(tenant),
                OsString::from("--trust-config"),
                OsString::from(&tc_swapped_str),
                OsString::from("--no-rollback-check"),
                OsString::from("-o"),
                OsString::from("json"),
            ],
            &AlwaysAcceptVerifier,
            &mut out_buf,
            &mut err_buf,
        ),
        MunioExitCode::PolicyRefused
    );
    assert!(
        String::from_utf8_lossy(&out_buf)
            .contains("\"reason\":\"trust_config_governance_key_mismatch\"")
    );

    out_buf.clear();
    err_buf.clear();
    let no_root_anchor_id = read_anchor_id_from_dir(&no_root_dir)?;
    assert_eq!(
        run_os_with_context(
            &[
                OsString::from("anchor"),
                OsString::from("verify-log"),
                OsString::from("--anchor-dir"),
                OsString::from(&no_root_str),
                OsString::from("--tenant"),
                OsString::from(tenant),
                OsString::from("--trust-config"),
                OsString::from(&tc_base_str),
                OsString::from("--no-rollback-check"),
                OsString::from("-o"),
                OsString::from("json"),
            ],
            Some(AnchorVerificationContext::new_with_epoch_trusted_keys(
                &AlwaysAcceptVerifier,
                no_root_anchor_id,
                CryptoProfile::HybridDefenseInDepth,
                suite,
                &[EpochTrustedKeys::new(1, sample_full_suite_bound_keys())],
                sample_checkpoint_trust_policy(),
                sample_key_set_epoch_policy(),
                &binding1,
            )?),
            &mut out_buf,
            &mut err_buf,
        ),
        MunioExitCode::ValidationError
    );
    assert!(String::from_utf8_lossy(&out_buf).contains("\"reason\":\"invalid_trust_config\""));

    // Bootstrap anchor with empty governance keys rejects non-empty governance keys later.
    #[cfg(feature = "bootstrap-empty-governance")]
    {
        let boot_cfg = ApproverPrincipalConfig::new(pid("anchor:boot-gov")?, [pid("mgmt:01")?])?
            .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, anchor_keys)])?
            .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
            .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?
            .with_bootstrap_allow_empty_governance_keys();
        assert!(boot_cfg.verify_governance_keys(&[]).is_ok());
        assert_eq!(
            boot_cfg.verify_governance_keys(std::slice::from_ref(&gov_key_0)),
            Err(ApproverError::TrustConfigGovernanceKeyMismatch)
        );
    }
    #[cfg(not(feature = "bootstrap-empty-governance"))]
    {
        let _ = &anchor_keys;
    }

    // BoundGovernanceKey::from_trusted_key and validate reject each empty/malformed field
    // independently.
    let bad_alg = TrustedComponentKey {
        algorithm: String::new(),
        key_id: String::from("gov-k"),
        public_key: vec![0x01; 32],
    };
    let bad_kid = TrustedComponentKey {
        algorithm: String::from("ed25519"),
        key_id: String::new(),
        public_key: vec![0x01; 32],
    };
    let bad_pk = TrustedComponentKey {
        algorithm: String::from("ed25519"),
        key_id: String::from("gov-k"),
        public_key: Vec::new(),
    };
    for bad in [&bad_alg, &bad_kid, &bad_pk] {
        assert_eq!(
            BoundGovernanceKey::from_trusted_key(bad),
            Err(ApproverError::CorruptPrincipalBinding(
                "bound governance key algorithm, key_id, and public_key must not be empty"
            ))
        );
    }
    let valid_bound_gov = BoundGovernanceKey::from_trusted_key(&gov_key_0)?;
    assert_eq!(valid_bound_gov.validate(), Ok(()));
    assert_eq!(
        BoundGovernanceKey {
            algorithm: String::new(),
            ..valid_bound_gov.clone()
        }
        .validate(),
        Err(ApproverError::CorruptPrincipalBinding(
            "bound governance key algorithm and key_id must not be empty"
        ))
    );
    assert_eq!(
        BoundGovernanceKey {
            key_id: String::new(),
            ..valid_bound_gov.clone()
        }
        .validate(),
        Err(ApproverError::CorruptPrincipalBinding(
            "bound governance key algorithm and key_id must not be empty"
        ))
    );
    assert_eq!(
        BoundGovernanceKey {
            public_key_sha512: String::from("not-a-sha512-digest"),
            ..valid_bound_gov
        }
        .validate(),
        Err(ApproverError::CorruptPrincipalBinding(
            "bound governance key public_key_sha512 must be canonical 128-char lowercase hex"
        ))
    );

    // BoundGovernanceTrustRoot::matches_binding requires both digest and epoch equality,
    // and JSON roundtrip enforces [0, MCJ1_MAX_SAFE_INT] exact boundaries.
    let alt_gov_suite_keys = vec![
        TrustedComponentKey {
            algorithm: gov_key_0.algorithm.clone(),
            key_id: gov_key_0.key_id.clone(),
            public_key: vec![0x99; 32],
        },
        gov_key_1,
        gov_key_2,
    ];
    let reg1_alt =
        GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
            root_epoch: 1,
            governance_suite: suite,
            trusted_keys: alt_gov_suite_keys,
        }])?;
    let binding1_alt = reg1_alt.active_root().binding();
    assert!(bound_root_1.matches_binding(&binding1));
    assert!(!bound_root_1.matches_binding(&binding2));
    assert!(!bound_root_1.matches_binding(&binding1_alt));

    let digest_a = *binding1.keyset_digest();
    let max_safe_u64 = u64::try_from(MCJ1_MAX_SAFE_INT)?;
    let root_zero = BoundGovernanceTrustRoot {
        keyset_digest: digest_a,
        root_epoch: 0,
    };
    let zero_json = root_zero.to_json_value()?;
    assert_eq!(
        BoundGovernanceTrustRoot::from_json_value(&zero_json)?,
        Some(root_zero)
    );
    let root_max = BoundGovernanceTrustRoot {
        keyset_digest: digest_a,
        root_epoch: max_safe_u64,
    };
    let max_json = root_max.to_json_value()?;
    assert_eq!(
        BoundGovernanceTrustRoot::from_json_value(&max_json)?,
        Some(root_max)
    );
    let root_over = BoundGovernanceTrustRoot {
        keyset_digest: digest_a,
        root_epoch: max_safe_u64 + 1,
    };
    assert_eq!(
        root_over.to_json_value(),
        Err(ApproverError::CorruptPrincipalBinding(
            "bound_governance_trust_root root_epoch exceeds MCJ-1 safe integer range"
        ))
    );
    for bad_epoch in [-1_i64, MCJ1_MAX_SAFE_INT + 1] {
        let mut obj = BTreeMap::new();
        obj.insert(
            String::from("keyset_digest"),
            JsonValue::String(digest_a.to_hex()),
        );
        obj.insert(String::from("root_epoch"), JsonValue::Int(bad_epoch));
        assert_eq!(
            BoundGovernanceTrustRoot::from_json_value(&JsonValue::Object(obj)),
            Err(ApproverError::CorruptPrincipalBinding(
                "bound_governance_trust_root root_epoch must be a non-negative MCJ-1 safe integer"
            ))
        );
    }

    // BoundCheckpointPolicy exact MCJ-1 safe boundaries, JSON roundtrip, principal accessor,
    // and load_trust_config boundary enforcement.
    let max_policy = BoundCheckpointPolicy::new(
        BoundCheckpointPolicy::MAX_SAFE_U64,
        BoundCheckpointPolicy::MAX_SAFE_U64,
        0,
        BoundCheckpointPolicy::MAX_SAFE_U64,
    )?;
    assert_eq!(max_policy.validate(), Ok(()));
    let max_policy_json = max_policy.to_json_value()?;
    assert_eq!(
        BoundCheckpointPolicy::from_json_value(&max_policy_json)?,
        max_policy
    );
    for invalid in [
        BoundCheckpointPolicy {
            trust_root_id: BoundCheckpointPolicy::MAX_SAFE_U64 + 1,
            ..max_policy
        },
        BoundCheckpointPolicy {
            role_id: BoundCheckpointPolicy::MAX_SAFE_U64 + 1,
            ..max_policy
        },
        BoundCheckpointPolicy {
            key_set_epoch_max: BoundCheckpointPolicy::MAX_SAFE_U64 + 1,
            ..max_policy
        },
    ] {
        assert!(matches!(
            invalid.validate(),
            Err(ApproverError::InvalidCheckpointPolicy(_))
        ));
    }
    for bad_raw in [-1_i64, MCJ1_MAX_SAFE_INT + 1] {
        let mut obj = BTreeMap::new();
        obj.insert(String::from("trust_root_id"), JsonValue::Int(1));
        obj.insert(String::from("role_id"), JsonValue::Int(1));
        obj.insert(String::from("key_set_epoch_min"), JsonValue::Int(bad_raw));
        obj.insert(
            String::from("key_set_epoch_max"),
            JsonValue::Int(MCJ1_MAX_SAFE_INT),
        );
        assert_eq!(
            BoundCheckpointPolicy::from_json_value(&JsonValue::Object(obj)),
            Err(ApproverError::CorruptPrincipalBinding(
                "bound_checkpoint_policy integer field out of MCJ-1 safe range"
            ))
        );
    }

    let bound_cfg = ApproverPrincipalConfig::new(
        PrincipalId::parse("approver-authority")?,
        vec![PrincipalId::parse("server-runtime")?],
    )?
    .with_bound_checkpoint_policy(max_policy)?;
    assert_eq!(bound_cfg.bound_checkpoint_policy(), Some(max_policy));

    let tc_dir = TempDir::new("checkpoint-policy-bounds")?;
    let tc_file = tc_dir.path().join("trust-config.json");
    let ed_aa = "aa".repeat(32);
    let ed_bb = "bb".repeat(32);
    let max_safe = MCJ1_MAX_SAFE_INT;
    // Missing epoch_trusted_keys MUST fail closed.
    let missing_epoch_tc = format!(
        "{{\"checkpoint_role_id\":{max_safe},\"checkpoint_trust_root_id\":{max_safe},\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"{ed_bb}\"}}],\"key_set_epoch_max\":{max_safe},\"key_set_epoch_min\":0,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
    );
    write_restricted_file(&tc_file, missing_epoch_tc.as_bytes())?;
    assert!(matches!(
        load_trust_config(&tc_file),
        Err(ApproverError::InvalidTrustConfig(_))
    ));

    // Multi-epoch range (0..=max_safe) WITH explicit epoch_trusted_keys succeeds at the
    // exact MCJ-1 safe integer ceiling.
    let ok_boundary_tc = format!(
        "{{\"checkpoint_role_id\":{max_safe},\"checkpoint_trust_root_id\":{max_safe},\"epoch_trusted_keys\":[{{\"key_set_epoch\":0,\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"{ed_aa}\"}}]}},{{\"key_set_epoch\":{max_safe},\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"{ed_aa}\"}}]}}],\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"{ed_bb}\"}}],\"key_set_epoch_max\":{max_safe},\"key_set_epoch_min\":0,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
    );
    write_restricted_file(&tc_file, ok_boundary_tc.as_bytes())?;
    let parsed_boundary = load_trust_config(&tc_file)?;
    assert_eq!(parsed_boundary.checkpoint_policy, max_policy);
    assert_eq!(parsed_boundary.epoch_trusted_keys.len(), 2);

    for bad_val in [-1_i64, MCJ1_MAX_SAFE_INT + 1] {
        let bad_boundary_tc = format!(
            "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"k\",\"public_key_hex\":\"{ed_aa}\"}}]}}],\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"g\",\"public_key_hex\":\"{ed_bb}\"}}],\"key_set_epoch_max\":{max_safe},\"key_set_epoch_min\":{bad_val},\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n"
        );
        write_restricted_file(&tc_file, bad_boundary_tc.as_bytes())?;
        assert!(matches!(
            load_trust_config(&tc_file),
            Err(ApproverError::InvalidTrustConfig(_))
        ));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn out_of_band_verification_context_and_profile_epoch_assurance_epoch_keys_hardening() -> TestResult
{
    // 1. Error Display, exit-code, and machine-readable reason mappings for new variants.
    for (err, expected_exit, expected_reason) in [
        (
            ApproverError::BoundEpochAnchorKeysMismatch {
                bound_epoch_count: 2,
                requested_epoch_count: 1,
            },
            MunioExitCode::Conflict,
            "bound_epoch_anchor_keys_mismatch",
        ),
        (
            ApproverError::BoundProfileEpochMismatch {
                bound: 3,
                requested: 4,
            },
            MunioExitCode::Conflict,
            "bound_profile_epoch_mismatch",
        ),
        (
            ApproverError::BoundAssuranceLabelMismatch {
                bound: Some(AssuranceLabel::FullDiversity),
                requested: None,
            },
            MunioExitCode::Conflict,
            "bound_assurance_label_mismatch",
        ),
        (
            ApproverError::TrustConfigProfileEpochMismatch {
                bound: 3,
                supplied: 2,
            },
            MunioExitCode::PolicyRefused,
            "trust_config_profile_epoch_mismatch",
        ),
        (
            ApproverError::TrustConfigAssuranceLabelMismatch {
                bound: Some(AssuranceLabel::FullDiversity),
                supplied: Some(AssuranceLabel::ReducedDiversity),
            },
            MunioExitCode::PolicyRefused,
            "trust_config_assurance_label_mismatch",
        ),
        (
            ApproverError::InvalidVerificationContext("bad ctx"),
            MunioExitCode::PolicyRefused,
            "invalid_verification_context",
        ),
    ] {
        assert!(!err.to_string().is_empty());
        assert_eq!(map_approver_error_exit(&err), expected_exit);
        assert_eq!(map_approver_error_reason(&err), expected_reason);
    }

    // 2. Principal config profile_epoch / observed_assurance_label / epoch_anchor_keys
    //    builders, getters, validation boundaries, and verifiers.
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let k1 = sample_full_suite_bound_keys();
    let mut k2 = k1.clone();
    k2[0].key_id = String::from("anc-0-e2");
    let gov = vec![sample_single_bound_governance_key()];
    let b1: Vec<BoundAnchorKey> = k1
        .iter()
        .map(BoundAnchorKey::from_trusted_key)
        .collect::<Result<_, _>>()?;
    let b2: Vec<BoundAnchorKey> = k2
        .iter()
        .map(BoundAnchorKey::from_trusted_key)
        .collect::<Result<_, _>>()?;

    let base = ApproverPrincipalConfig::new(pid("anchor:oob-1")?, [pid("mgmt:oob-1")?])?
        .with_bound_trusted_governance_keys(&gov)?
        .with_bound_governance_trust_root(sample_bound_governance_trust_root()?)
        .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
        .with_bound_checkpoint_policy(BoundCheckpointPolicy::new(1, 1, 1, 2)?)?;

    assert!(matches!(
        base.clone()
            .with_bound_profile_epoch(BoundCheckpointPolicy::MAX_SAFE_U64 + 1),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));
    assert!(matches!(
        base.clone()
            .with_bound_epoch_anchor_keys(vec![(1, b1.clone()), (1, b2.clone()),]),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));
    assert!(matches!(
        base.clone().with_bound_epoch_anchor_keys(vec![(
            BoundCheckpointPolicy::MAX_SAFE_U64 + 1,
            b1.clone()
        )]),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));
    assert!(matches!(
        base.clone()
            .with_bound_epoch_anchor_keys(vec![(1, Vec::new())]),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));

    let multi = base
        .with_bound_profile_epoch(3)?
        .with_bound_observed_assurance_label(Some(AssuranceLabel::FullDiversity))
        .with_bound_epoch_trusted_keys(&[
            EpochTrustedKeys::new(1, k1.clone()),
            EpochTrustedKeys::new(2, k2.clone()),
        ])?;
    assert_eq!(multi.bound_profile_epoch(), 3);
    assert_eq!(
        multi.bound_observed_assurance_label(),
        Some(AssuranceLabel::FullDiversity)
    );
    assert_eq!(multi.bound_epoch_anchor_keys().len(), 2);
    assert_eq!(
        multi.verify_profile_epoch_and_assurance_label(3, Some(AssuranceLabel::FullDiversity)),
        Ok(())
    );
    assert_eq!(
        multi.verify_profile_epoch_and_assurance_label(2, Some(AssuranceLabel::FullDiversity)),
        Err(ApproverError::TrustConfigProfileEpochMismatch {
            bound: 3,
            supplied: 2,
        })
    );
    assert_eq!(
        multi.verify_profile_epoch_and_assurance_label(3, Some(AssuranceLabel::ReducedDiversity)),
        Err(ApproverError::TrustConfigAssuranceLabelMismatch {
            bound: Some(AssuranceLabel::FullDiversity),
            supplied: Some(AssuranceLabel::ReducedDiversity),
        })
    );
    assert_eq!(
        multi.verify_epoch_trusted_keys(&[
            EpochTrustedKeys::new(1, k1.clone()),
            EpochTrustedKeys::new(2, k2.clone()),
        ]),
        Ok(())
    );
    assert_eq!(
        multi.verify_epoch_trusted_keys(&[EpochTrustedKeys::new(1, k1.clone())]),
        Err(ApproverError::TrustConfigKeyMismatch)
    );

    // 3. Round-trip persistence and conflict detection on re-init with mismatched
    //    profile_epoch / observed_assurance_label / bound_epoch_anchor_keys.
    let dir = TempDir::new("munio-approver-oob-roundtrip")?;
    let anchor_dir = dir.path().join("anchor");
    bind_anchor_principal(&anchor_dir, &multi)?;
    let reloaded = read_bound_principal_policy(&anchor_dir)?;
    assert_eq!(reloaded.bound_profile_epoch(), 3);
    assert_eq!(
        reloaded.bound_observed_assurance_label(),
        Some(AssuranceLabel::FullDiversity)
    );
    assert_eq!(
        reloaded.bound_epoch_anchor_keys(),
        multi.bound_epoch_anchor_keys()
    );
    assert_eq!(
        bind_anchor_principal(&anchor_dir, &multi.clone().with_bound_profile_epoch(4)?),
        Err(ApproverError::BoundProfileEpochMismatch {
            bound: 3,
            requested: 4,
        })
    );
    assert_eq!(
        bind_anchor_principal(
            &anchor_dir,
            &multi.clone().with_bound_observed_assurance_label(None)
        ),
        Err(ApproverError::BoundAssuranceLabelMismatch {
            bound: Some(AssuranceLabel::FullDiversity),
            requested: None,
        })
    );
    assert_eq!(
        bind_anchor_principal(
            &anchor_dir,
            &multi.clone().with_bound_epoch_trusted_keys(&[
                EpochTrustedKeys::new(1, k2.clone()),
                EpochTrustedKeys::new(2, k1.clone()),
            ])?
        ),
        Err(ApproverError::BoundEpochAnchorKeysMismatch {
            bound_epoch_count: 2,
            requested_epoch_count: 2,
        })
    );

    // 4. Out-of-band AnchorVerificationContext rejects dual-file tampering when BOTH
    //    .munio-approver-principal and --trust-config are rewritten to attacker keys/policy.
    let attacker_dir = dir.path().join("attacker-anchor");
    let attacker_keys: Vec<TrustedComponentKey> = suite
        .component_algorithms()
        .iter()
        .enumerate()
        .map(|(idx, &alg)| TrustedComponentKey {
            algorithm: String::from(alg),
            key_id: format!("evil-{idx}"),
            public_key: test_pk_bytes(alg, 0xee),
        })
        .collect();
    let attacker_cfg = ApproverPrincipalConfig::new(pid("anchor:evil-1")?, [pid("mgmt:evil-1")?])?
        .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, attacker_keys)])?
        .with_bound_trusted_governance_keys(&sample_governance_trust_root_keys())?
        .with_bound_governance_trust_root(sample_bound_governance_trust_root()?)
        .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
        .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;
    bind_anchor_principal(&attacker_dir, &attacker_cfg)?;
    let attacker_tc_path = dir.path().join("attacker-tc.json");
    let attacker_tc_json = format!(
        "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"evil-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"evil-1\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"evil-2\",\"public_key_hex\":\"{}\"}}]}}],\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"gov-0\",\"public_key_hex\":\"{}\"}}],\"governance_trust_root\":{},\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
        test_pk_hex("ed25519", 0xee),
        test_pk_hex("ml-dsa-65", 0xee),
        test_pk_hex("slh-dsa-sha2-192s", 0xee),
        test_pk_hex("ed25519", 0x00),
        sample_governance_trust_root_json(),
        suite.as_str(),
    );
    write_restricted_file(&attacker_tc_path, attacker_tc_json.as_bytes())?;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let tamper_code = run_os_with_default_verifier(
        &[
            OsString::from("anchor"),
            OsString::from("verify-log"),
            OsString::from("--anchor-dir"),
            OsString::from(attacker_dir.to_string_lossy().as_ref()),
            OsString::from("--tenant"),
            OsString::from("0193a8b2-7c4d-7e01-8a9b-0123456789ab"),
            OsString::from("--trust-config"),
            OsString::from(attacker_tc_path.to_string_lossy().as_ref()),
            OsString::from("--no-rollback-check"),
            OsString::from("-o"),
            OsString::from("json"),
        ],
        &AlwaysAcceptVerifier,
        &mut out,
        &mut err,
    );
    assert_eq!(tamper_code, MunioExitCode::PolicyRefused);
    assert!(String::from_utf8_lossy(&out).contains("\"reason\":\"trust_config_key_mismatch\""));

    // AnchorVerificationContext rejects out-of-range profile_epoch and malformed epoch keys.
    let epoch_policy = KeySetEpochPolicy::Range {
        min_epoch: 1,
        max_epoch: 2,
    };
    let sample_root = sample_governance_trust_root_binding()?;
    assert!(matches!(
        AnchorVerificationContext::new_with_epoch_trusted_keys(
            &AlwaysAcceptVerifier,
            sample_anchor_id()?,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            &[EpochTrustedKeys::new(3, k1.clone())],
            sample_checkpoint_trust_policy(),
            epoch_policy,
            &sample_root,
        ),
        Err(ApproverError::InvalidVerificationContext(_))
    ));
    assert!(matches!(
        AnchorVerificationContext::new_with_epoch_trusted_keys(
            &AlwaysAcceptVerifier,
            sample_anchor_id()?,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            &[
                EpochTrustedKeys::new(1, k1.clone()),
                EpochTrustedKeys::new(1, k2.clone()),
            ],
            sample_checkpoint_trust_policy(),
            epoch_policy,
            &sample_root,
        ),
        Err(ApproverError::InvalidVerificationContext(_))
    ));
    let ctx_multi = AnchorVerificationContext::new_with_epoch_trusted_keys(
        &AlwaysAcceptVerifier,
        sample_anchor_id()?,
        CryptoProfile::HybridDefenseInDepth,
        suite,
        &[EpochTrustedKeys::new(1, k1), EpochTrustedKeys::new(2, k2)],
        sample_checkpoint_trust_policy(),
        epoch_policy,
        &sample_root,
    )?;
    assert!(matches!(
        ctx_multi
            .clone()
            .with_expected_profile_epoch(BoundCheckpointPolicy::MAX_SAFE_U64 + 1),
        Err(ApproverError::InvalidVerificationContext(_))
    ));
    let ctx_ok = ctx_multi
        .with_expected_profile_epoch(3)?
        .with_expected_observed_assurance_label(Some(AssuranceLabel::FullDiversity));
    assert_eq!(ctx_ok.expected_profile_epoch(), 3);
    assert_eq!(
        ctx_ok.expected_observed_assurance_label(),
        Some(AssuranceLabel::FullDiversity)
    );
    assert_eq!(ctx_ok.expected_epoch_anchor_keys().len(), 2);

    Ok(())
}

#[test]
fn max_safe_u64_boundaries_and_epoch_policy_validation_portable()
-> Result<(), Box<dyn std::error::Error>> {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let max = BoundCheckpointPolicy::MAX_SAFE_U64;
    let k1 = sample_full_suite_bound_keys();
    let mut k2 = k1.clone();
    k2[0].key_id = String::from("anc-0-e2");
    let gov = vec![sample_single_bound_governance_key()];
    let b1: Vec<BoundAnchorKey> = k1
        .iter()
        .map(BoundAnchorKey::from_trusted_key)
        .collect::<Result<_, _>>()?;
    let b2: Vec<BoundAnchorKey> = k2
        .iter()
        .map(BoundAnchorKey::from_trusted_key)
        .collect::<Result<_, _>>()?;

    let sample_root = sample_governance_trust_root_binding()?;
    let sample_bound_root = sample_bound_governance_trust_root()?;

    // 1. Exact MAX_SAFE_U64 is valid end-to-end across principal config, serialization,
    //    parsing, and verification context.
    let max_cfg = ApproverPrincipalConfig::new(pid("anchor:max-1")?, [pid("mgmt:max-1")?])?
        .with_bound_trusted_governance_keys(&gov)?
        .with_bound_governance_trust_root(sample_bound_root)
        .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
        .with_bound_profile_epoch(max)?
        .with_bound_checkpoint_policy(BoundCheckpointPolicy::new(1, 1, max, max)?)?
        .with_bound_epoch_anchor_keys(vec![(max, b1.clone())])?;
    max_cfg.verify_epoch_trusted_keys(&[EpochTrustedKeys::new(max, k1.clone())])?;
    assert!(matches!(
        max_cfg.verify_epoch_trusted_keys(&[EpochTrustedKeys::new(max + 1, k1.clone())]),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));
    let max_bytes = serialize_principal_policy(&max_cfg)?;
    let reloaded = parse_principal_policy(std::str::from_utf8(&max_bytes)?)?;
    assert_eq!(reloaded.bound_profile_epoch(), max);
    assert!(reloaded.bound_epoch_anchor_keys().contains_key(&max));

    let max_ctx = AnchorVerificationContext::new_with_epoch_trusted_keys(
        &AlwaysAcceptVerifier,
        sample_anchor_id()?,
        CryptoProfile::HybridDefenseInDepth,
        suite,
        &[EpochTrustedKeys::new(max, k1)],
        sample_checkpoint_trust_policy(),
        KeySetEpochPolicy::Exact(max),
        &sample_root,
    )?
    .with_expected_profile_epoch(max)?;
    assert_eq!(max_ctx.expected_profile_epoch(), max);

    // 2. Direct parser checks for duplicate and unsorted bound_epoch_anchor_keys.
    let good_multi_cfg =
        ApproverPrincipalConfig::new(pid("anchor:parse-1")?, [pid("mgmt:parse-1")?])?
            .with_bound_trusted_governance_keys(&gov)?
            .with_bound_governance_trust_root(sample_bound_root)
            .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
            .with_bound_checkpoint_policy(BoundCheckpointPolicy::new(1, 1, 1, 2)?)?
            .with_bound_epoch_anchor_keys(vec![(1, b1.clone()), (2, b2)])?;
    let canonical_bytes = serialize_principal_policy(&good_multi_cfg)?;
    let canonical_str = std::str::from_utf8(&canonical_bytes)?;
    let dup_str = canonical_str.replacen("\"key_set_epoch\":2", "\"key_set_epoch\":1", 1);
    assert!(matches!(
        parse_principal_policy(&dup_str),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));
    let swapped_str = canonical_str
        .replacen("\"key_set_epoch\":1", "\"key_set_epoch\":9", 1)
        .replacen("\"key_set_epoch\":2", "\"key_set_epoch\":1", 1)
        .replacen("\"key_set_epoch\":9", "\"key_set_epoch\":2", 1);
    assert!(matches!(
        parse_principal_policy(&swapped_str),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));

    // 3. AnchorVerificationContext::with_key_set_epoch_policy boundary checks against
    //    pinned expected_epoch_anchor_keys (epoch 2).
    let ctx_epoch2 = AnchorVerificationContext::new(
        &AlwaysAcceptVerifier,
        sample_anchor_id()?,
        CryptoProfile::HybridDefenseInDepth,
        suite,
        vec![(2, b1)],
        sample_checkpoint_trust_policy(),
        KeySetEpochPolicy::Range {
            min_epoch: 1,
            max_epoch: 3,
        },
        &sample_root,
    )?;
    let narrowed = ctx_epoch2
        .clone()
        .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(2))?;
    assert_eq!(narrowed.expected_epoch_anchor_keys().len(), 1);
    assert!(matches!(
        ctx_epoch2
            .clone()
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(3)),
        Err(ApproverError::InvalidVerificationContext(_))
    ));
    assert!(matches!(
        ctx_epoch2.with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
        Err(ApproverError::InvalidVerificationContext(_))
    ));

    Ok(())
}

#[cfg(unix)]
#[test]
fn max_safe_u64_boundaries_and_epoch_policy_disk_edge_cases()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new("approver-max-safe-and-epoch-edges")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let max = BoundCheckpointPolicy::MAX_SAFE_U64;
    let k1 = sample_full_suite_bound_keys();
    let gov = vec![sample_single_bound_governance_key()];
    let b1: Vec<BoundAnchorKey> = k1
        .iter()
        .map(BoundAnchorKey::from_trusted_key)
        .collect::<Result<_, _>>()?;

    let bound_gov_root = sample_bound_governance_trust_root()?;
    // 1. Exact MAX_SAFE_U64 persists and reloads cleanly across disk binding and trust-config.
    let max_cfg = ApproverPrincipalConfig::new(pid("anchor:max-1")?, [pid("mgmt:max-1")?])?
        .with_bound_trusted_governance_keys(&gov)?
        .with_bound_governance_trust_root(bound_gov_root)
        .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
        .with_bound_profile_epoch(max)?
        .with_bound_checkpoint_policy(BoundCheckpointPolicy::new(1, 1, max, max)?)?
        .with_bound_epoch_anchor_keys(vec![(max, b1.clone())])?;
    let max_anchor_dir = dir.path().join("max-anchor");
    bind_anchor_principal(&max_anchor_dir, &max_cfg)?;
    let reloaded = read_bound_principal_policy(&max_anchor_dir)?;
    assert_eq!(reloaded.bound_profile_epoch(), max);
    assert!(reloaded.bound_epoch_anchor_keys().contains_key(&max));

    let keys_json = format!(
        "[{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"anc-1\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"anc-2\",\"public_key_hex\":\"{}\"}}]",
        test_pk_hex("ed25519", 0xaa),
        test_pk_hex("ml-dsa-65", 0x11),
        test_pk_hex("slh-dsa-sha2-192s", 0x55),
    );
    let gov_json = format!(
        "[{{\"algorithm\":\"ed25519\",\"key_id\":\"gov-0\",\"public_key_hex\":\"{}\"}}]",
        test_pk_hex("ed25519", 0x00),
    );
    let max_tc_path = dir.path().join("tc-max.json");
    let max_tc_json = format!(
        "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":{max},\"trusted_keys\":{keys_json}}}],\"governance_keys\":{gov_json},\"key_set_epoch_max\":{max},\"key_set_epoch_min\":{max},\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":{max},\"suite\":\"{}\"}}\n",
        suite.as_str(),
    );
    write_restricted_file(&max_tc_path, max_tc_json.as_bytes())?;
    let loaded_max_tc = load_trust_config(&max_tc_path)?;
    assert_eq!(loaded_max_tc.profile_epoch, max);
    assert_eq!(loaded_max_tc.epoch_trusted_keys.len(), 1);
    assert_eq!(loaded_max_tc.epoch_trusted_keys[0].key_set_epoch, max);

    // 2. Checkpoint policy requires non-empty in-range bound_epoch_anchor_keys on bind.
    let empty_multi_cfg =
        ApproverPrincipalConfig::new(pid("anchor:edge-1")?, [pid("mgmt:edge-1")?])?
            .with_bound_trusted_governance_keys(&gov)?
            .with_bound_governance_trust_root(bound_gov_root)
            .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
            .with_bound_checkpoint_policy(BoundCheckpointPolicy::new(1, 1, 1, 2)?)?;
    assert!(matches!(
        bind_anchor_principal(&dir.path().join("empty-multi"), &empty_multi_cfg),
        Err(ApproverError::UnboundAnchorKeys)
    ));

    let low_oob_cfg = ApproverPrincipalConfig::new(pid("anchor:edge-2")?, [pid("mgmt:edge-2")?])?
        .with_bound_trusted_governance_keys(&gov)?
        .with_bound_governance_trust_root(bound_gov_root)
        .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
        .with_bound_checkpoint_policy(BoundCheckpointPolicy::new(1, 1, 2, 3)?)?
        .with_bound_epoch_anchor_keys(vec![(1, b1.clone())])?;
    assert!(matches!(
        bind_anchor_principal(&dir.path().join("low-oob"), &low_oob_cfg),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));

    let high_oob_cfg = ApproverPrincipalConfig::new(pid("anchor:edge-3")?, [pid("mgmt:edge-3")?])?
        .with_bound_trusted_governance_keys(&gov)?
        .with_bound_governance_trust_root(bound_gov_root)
        .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
        .with_bound_checkpoint_policy(BoundCheckpointPolicy::new(1, 1, 1, 2)?)?
        .with_bound_epoch_anchor_keys(vec![(3, b1)])?;
    assert!(matches!(
        bind_anchor_principal(&dir.path().join("high-oob"), &high_oob_cfg),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));

    // 3. load_trust_config rejects out-of-range, duplicate, and unsorted epoch_trusted_keys.
    for (name, min_e, max_e, ep_a, ep_b) in [
        ("tc-low-oob.json", 2u64, 3u64, 1u64, 2u64),
        ("tc-high-oob.json", 1u64, 2u64, 1u64, 3u64),
        ("tc-dup-ep.json", 1u64, 3u64, 1u64, 1u64),
        ("tc-unsorted-ep.json", 1u64, 3u64, 2u64, 1u64),
    ] {
        let tc_path = dir.path().join(name);
        let tc_json = format!(
            "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":{ep_a},\"trusted_keys\":{keys_json}}},{{\"key_set_epoch\":{ep_b},\"trusted_keys\":{keys_json}}}],\"governance_keys\":{gov_json},\"key_set_epoch_max\":{max_e},\"key_set_epoch_min\":{min_e},\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
            suite.as_str(),
        );
        write_restricted_file(&tc_path, tc_json.as_bytes())?;
        assert!(matches!(
            load_trust_config(&tc_path),
            Err(ApproverError::InvalidTrustConfig(_))
        ));
    }

    Ok(())
}

#[test]
fn parser_and_context_validation_edge_cases_portable() -> Result<(), Box<dyn std::error::Error>> {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let k1 = sample_full_suite_bound_keys();
    let mut k2 = k1.clone();
    k2[0].key_id = String::from("anc-0-e2");
    let b1: Vec<BoundAnchorKey> = k1
        .iter()
        .map(BoundAnchorKey::from_trusted_key)
        .collect::<Result<_, _>>()?;

    // 1. Direct parser negative matrix for parse_bound_epoch_anchor_keys and
    //    parse_bound_governance_keys.
    for bad_epoch_entries in [
        vec![JsonValue::Int(1)],
        vec![JsonValue::Object(BTreeMap::new())],
        vec![JsonValue::Object(BTreeMap::from([
            (
                String::from("key_set_epoch"),
                JsonValue::String(String::from("1")),
            ),
            (String::from("trusted_keys"), JsonValue::Array(Vec::new())),
        ]))],
        vec![JsonValue::Object(BTreeMap::from([
            (String::from("key_set_epoch"), JsonValue::Int(-1)),
            (String::from("trusted_keys"), JsonValue::Array(Vec::new())),
        ]))],
        vec![JsonValue::Object(BTreeMap::from([
            (String::from("key_set_epoch"), JsonValue::Int(1)),
            (String::from("trusted_keys"), JsonValue::Null),
        ]))],
        vec![JsonValue::Object(BTreeMap::from([
            (String::from("key_set_epoch"), JsonValue::Int(1)),
            (String::from("trusted_keys"), JsonValue::Array(Vec::new())),
        ]))],
    ] {
        assert!(matches!(
            parse_bound_epoch_anchor_keys(&bad_epoch_entries),
            Err(ApproverError::CorruptPrincipalBinding(_))
        ));
    }

    let valid_gov_hash = "a".repeat(128);
    let gov_entry = |alg: &str, kid: &str, hash: &str| {
        JsonValue::Object(BTreeMap::from([
            (
                String::from("algorithm"),
                JsonValue::String(String::from(alg)),
            ),
            (String::from("key_id"), JsonValue::String(String::from(kid))),
            (
                String::from("public_key_sha512"),
                JsonValue::String(String::from(hash)),
            ),
        ]))
    };
    for bad_gov_entries in [
        vec![JsonValue::Int(1)],
        vec![JsonValue::Object(BTreeMap::new())],
        vec![JsonValue::Object(BTreeMap::from([
            (String::from("algorithm"), JsonValue::Int(1)),
            (
                String::from("key_id"),
                JsonValue::String(String::from("g1")),
            ),
            (
                String::from("public_key_sha512"),
                JsonValue::String(valid_gov_hash.clone()),
            ),
        ]))],
        vec![JsonValue::Object(BTreeMap::from([
            (
                String::from("algorithm"),
                JsonValue::String(String::from("ed25519")),
            ),
            (String::from("key_id"), JsonValue::Int(1)),
            (
                String::from("public_key_sha512"),
                JsonValue::String(valid_gov_hash.clone()),
            ),
        ]))],
        vec![JsonValue::Object(BTreeMap::from([
            (
                String::from("algorithm"),
                JsonValue::String(String::from("ed25519")),
            ),
            (
                String::from("key_id"),
                JsonValue::String(String::from("g1")),
            ),
            (String::from("public_key_sha512"), JsonValue::Int(1)),
        ]))],
        vec![
            gov_entry("ed25519", "g1", &valid_gov_hash),
            gov_entry("ed25519", "g1", &valid_gov_hash),
        ],
        vec![
            gov_entry("ed25519", "g2", &valid_gov_hash),
            gov_entry("ed25519", "g1", &valid_gov_hash),
        ],
    ] {
        assert!(matches!(
            parse_bound_governance_keys(&bad_gov_entries),
            Err(ApproverError::CorruptPrincipalBinding(_))
        ));
    }

    // 2. Direct parse_principal_policy error matrix (LF/CR, canonicality, schema, fields).
    for bad_raw in [
        "{}",
        "{\n}\n",
        "{}\r\n",
        "{\"a\": 1}\n",
        "[]\n",
        "{\"a\":1}\n",
    ] {
        assert!(matches!(
            parse_principal_policy(bad_raw),
            Err(ApproverError::CorruptPrincipalBinding(_))
        ));
    }
    let gov = vec![sample_single_bound_governance_key()];
    let good_cfg = ApproverPrincipalConfig::new(pid("anchor:p-1")?, [pid("mgmt:p-1")?])?
        .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, k1.clone())])?
        .with_bound_trusted_governance_keys(&gov)?
        .with_bound_governance_trust_root(sample_bound_governance_trust_root()?)
        .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
        .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;
    let good_bytes = serialize_principal_policy(&good_cfg)?;
    let good_str = std::str::from_utf8(&good_bytes)?;
    for mutated in [
        good_str.replacen(PRINCIPAL_SCHEMA, "wrong-schema", 1),
        good_str.replacen(
            "\"governance_separation_enforced\":true",
            "\"governance_separation_enforced\":\"yes\"",
            1,
        ),
        good_str.replacen(
            "\"profile\":\"hybrid-defense-in-depth\"",
            "\"profile\":1",
            1,
        ),
        good_str.replacen(
            "\"profile\":\"hybrid-defense-in-depth\"",
            "\"profile\":\"unknown-profile\"",
            1,
        ),
        good_str.replacen("\"profile_epoch\":0", "\"profile_epoch\":\"0\"", 1),
        good_str.replacen("\"profile_epoch\":0", "\"profile_epoch\":-1", 1),
        good_str.replacen(
            "\"observed_assurance_label\":null",
            "\"observed_assurance_label\":\"bogus-label\"",
            1,
        ),
        good_str.replacen(
            "\"observed_assurance_label\":null",
            "\"observed_assurance_label\":42",
            1,
        ),
        good_str.replacen(suite.as_str(), "unknown-suite", 1),
    ] {
        assert!(matches!(
            parse_principal_policy(&mutated),
            Err(ApproverError::CorruptPrincipalBinding(_))
        ));
    }

    // 3. Context getters and error branches.
    let sample_root = sample_governance_trust_root_binding()?;
    let mut bad_tk = k1.clone();
    bad_tk[0].key_id.clear();
    assert!(matches!(
        AnchorVerificationContext::new_with_epoch_trusted_keys(
            &AlwaysAcceptVerifier,
            sample_anchor_id()?,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            &[EpochTrustedKeys::new(1, bad_tk)],
            sample_checkpoint_trust_policy(),
            KeySetEpochPolicy::Exact(1),
            &sample_root,
        ),
        Err(ApproverError::InvalidVerificationContext(_))
    ));
    assert!(matches!(
        AnchorVerificationContext::new(
            &AlwaysAcceptVerifier,
            sample_anchor_id()?,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            vec![(1, Vec::new())],
            sample_checkpoint_trust_policy(),
            KeySetEpochPolicy::Range {
                min_epoch: 1,
                max_epoch: 2,
            },
            &sample_root,
        ),
        Err(ApproverError::InvalidVerificationContext(_))
    ));
    let ctx_check = AnchorVerificationContext::new_with_epoch_trusted_keys(
        &AlwaysAcceptVerifier,
        sample_anchor_id()?,
        CryptoProfile::HybridDefenseInDepth,
        suite,
        &[EpochTrustedKeys::new(1, k1.clone())],
        sample_checkpoint_trust_policy(),
        KeySetEpochPolicy::Range {
            min_epoch: 1,
            max_epoch: 2,
        },
        &sample_root,
    )?;
    assert_eq!(
        ctx_check.checkpoint_trust_policy(),
        sample_checkpoint_trust_policy()
    );
    assert_eq!(
        ctx_check.key_set_epoch_policy(),
        KeySetEpochPolicy::Range {
            min_epoch: 1,
            max_epoch: 2,
        }
    );
    assert!(matches!(
        good_cfg.verify_epoch_trusted_keys(&[
            EpochTrustedKeys::new(1, k1),
            EpochTrustedKeys::new(1, k2),
        ]),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));
    assert!(matches!(
        validate_bound_anchor_key_set(vec![b1[0].clone(), b1[0].clone()]),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));

    Ok(())
}

#[cfg(unix)]
#[test]
fn trust_config_and_multi_epoch_high_water_verify_log_coverage()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new("approver-parser-and-hwm-multi-epoch")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let k1 = sample_full_suite_bound_keys();
    let mut k2 = k1.clone();
    k2[0].key_id = String::from("anc-0-e2");
    let b1: Vec<BoundAnchorKey> = k1
        .iter()
        .map(BoundAnchorKey::from_trusted_key)
        .collect::<Result<_, _>>()?;
    let b2: Vec<BoundAnchorKey> = k2
        .iter()
        .map(BoundAnchorKey::from_trusted_key)
        .collect::<Result<_, _>>()?;

    // 1. load_trust_config negative matrix for profile_epoch, observed_assurance_label, and
    //    epoch_trusted_keys field shapes.
    let keys_json = format!(
        "[{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"anc-1\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"anc-2\",\"public_key_hex\":\"{}\"}}]",
        test_pk_hex("ed25519", 0xaa),
        test_pk_hex("ml-dsa-65", 0x11),
        test_pk_hex("slh-dsa-sha2-192s", 0x55),
    );
    let gov_json = format!(
        "[{{\"algorithm\":\"ed25519\",\"key_id\":\"gov-0\",\"public_key_hex\":\"{}\"}}]",
        test_pk_hex("ed25519", 0x00),
    );
    let base_tc = format!(
        "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":{keys_json}}}],\"governance_keys\":{gov_json},\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
        suite.as_str(),
    );
    let no_ep_tc = format!(
        "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"governance_keys\":{gov_json},\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
        suite.as_str(),
    );
    let bad_tcs = [
            base_tc.replacen("\"profile\":", "\"profile_epoch\":-1,\"profile\":", 1),
            base_tc.replacen("\"profile\":", "\"profile_epoch\":\"0\",\"profile\":", 1),
            base_tc.replacen(
                "\"profile\":",
                "\"observed_assurance_label\":\"bogus\",\"profile\":",
                1,
            ),
            base_tc.replacen(
                "\"profile\":",
                "\"observed_assurance_label\":7,\"profile\":",
                1,
            ),
            no_ep_tc.replacen(
                "\"governance_keys\":",
                "\"epoch_trusted_keys\":[],\"governance_keys\":",
                1,
            ),
            no_ep_tc.replacen(
                "\"governance_keys\":",
                "\"epoch_trusted_keys\":7,\"governance_keys\":",
                1,
            ),
            no_ep_tc.replacen(
                "\"governance_keys\":",
                "\"epoch_trusted_keys\":[1],\"governance_keys\":",
                1,
            ),
            no_ep_tc.replacen(
                "\"governance_keys\":",
                "\"epoch_trusted_keys\":[{}],\"governance_keys\":",
                1,
            ),
            no_ep_tc.replacen(
                "\"governance_keys\":",
                "\"epoch_trusted_keys\":[{\"key_set_epoch\":\"1\",\"trusted_keys\":[]}],\"governance_keys\":",
                1,
            ),
            no_ep_tc.replacen(
                "\"governance_keys\":",
                "\"epoch_trusted_keys\":[{\"key_set_epoch\":-1,\"trusted_keys\":[]}],\"governance_keys\":",
                1,
            ),
            no_ep_tc.replacen(
                "\"governance_keys\":",
                "\"epoch_trusted_keys\":[{\"key_set_epoch\":1,\"trusted_keys\":null}],\"governance_keys\":",
                1,
            ),
        ];
    for (idx, body) in bad_tcs.iter().enumerate() {
        let tc_path = dir.path().join(format!("bad-tc-{idx}.json"));
        write_restricted_file(&tc_path, body.as_bytes())?;
        assert!(matches!(
            load_trust_config(&tc_path),
            Err(ApproverError::InvalidTrustConfig(_))
        ));
    }

    // 2. Multi-epoch verify-log WITH --high-water.
    let multi_dir = dir.path().join("multi-hwm-anchor");
    let hwm_dir = dir.path().join("multi-hwm-store");
    let hwm_store = std::sync::Arc::new(FileTenantHighWaterStore::create(&hwm_dir)?);
    let sample_root = sample_governance_trust_root_binding()?;
    let sample_gov_all = sample_governance_trust_root_keys();
    let multi_cfg = ApproverPrincipalConfig::new(pid("anchor:hwm-1")?, [pid("mgmt:hwm-1")?])?
        .with_bound_trusted_governance_keys(&sample_gov_all)?
        .with_bound_governance_trust_root(BoundGovernanceTrustRoot::from_binding(&sample_root))
        .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
        .with_bound_checkpoint_policy(BoundCheckpointPolicy::new(1, 1, 1, 2)?)?
        .with_bound_epoch_anchor_keys(vec![(1, b1.clone()), (2, b2.clone())])?;
    let signing_keys: Vec<munio_custody::sign::SigningComponentKey> = k1
        .iter()
        .map(|tk| munio_custody::sign::SigningComponentKey {
            algorithm: tk.algorithm.clone(),
            key_id: tk.key_id.clone(),
            secret_key: munio_custody::secret::SecretVec::new(vec![0x33u8; 32]),
        })
        .collect();
    let authority_cfg = AnchorAuthorityConfig::new(suite, signing_keys)
        .with_high_water_store(hwm_store)
        .with_excluded_governance_keys(sample_gov_all)
        .with_tail_authenticator(
            munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, k1), EpochTrustedKeys::new(2, k2)],
                std::sync::Arc::new(AlwaysAcceptVerifier),
            )
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Range {
                min_epoch: 1,
                max_epoch: 2,
            })
            .with_expected_trust_root(sample_root),
        );
    let mut host =
        ApproverAnchorHost::open(&multi_dir, multi_cfg, authority_cfg, AlwaysAcceptSigner)?;
    let tenant_id = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
    let _ack = host
        .authority_mut()
        .append_checkpoint(munio_trust_anchor::AnchoredFloorRecord {
            tenant_id,
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: munio_kernel::trust::FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 1,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x41; 64]),
            prev_checkpoint_digest: munio_trust_anchor::GENESIS_PREV_DIGEST,
        })?;
    drop(host);
    let multi_anchor_id = read_anchor_id_from_dir(&multi_dir)?;
    let keys2_json = format!(
        "[{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0-e2\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"anc-1\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"anc-2\",\"public_key_hex\":\"{}\"}}]",
        test_pk_hex("ed25519", 0xaa),
        test_pk_hex("ml-dsa-65", 0x11),
        test_pk_hex("slh-dsa-sha2-192s", 0x55),
    );
    let multi_tc_path = dir.path().join("multi-hwm-tc.json");
    let multi_tc_json = format!(
        "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":{keys_json}}},{{\"key_set_epoch\":2,\"trusted_keys\":{keys2_json}}}],\"governance_keys\":{gov_json},\"governance_trust_root\":{},\"key_set_epoch_max\":2,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
        sample_governance_trust_root_json(),
        suite.as_str(),
    );
    write_restricted_file(&multi_tc_path, multi_tc_json.as_bytes())?;

    let mut out = Vec::new();
    let mut err = Vec::new();
    let args = vec![
        OsString::from("anchor"),
        OsString::from("verify-log"),
        OsString::from("--anchor-dir"),
        OsString::from(multi_dir.to_string_lossy().as_ref()),
        OsString::from("--tenant"),
        OsString::from("0193a8b2-7c4d-7e01-8a9b-0123456789ab"),
        OsString::from("--trust-config"),
        OsString::from(multi_tc_path.to_string_lossy().as_ref()),
        OsString::from("--high-water"),
        OsString::from(hwm_dir.to_string_lossy().as_ref()),
        OsString::from("-o"),
        OsString::from("json"),
    ];
    let epoch_policy = KeySetEpochPolicy::Range {
        min_epoch: 1,
        max_epoch: 2,
    };

    // Mismatched expected_epoch_anchor_keys (only epoch 1) fails closed.
    let wrong_ep_ctx = AnchorVerificationContext::new(
        &AlwaysAcceptVerifier,
        multi_anchor_id,
        CryptoProfile::HybridDefenseInDepth,
        suite,
        vec![(1, b1.clone())],
        sample_checkpoint_trust_policy(),
        epoch_policy,
        &sample_root,
    )?;
    let wrong_ep_code = run_os_with_context(&args, Some(wrong_ep_ctx), &mut out, &mut err);
    assert_eq!(wrong_ep_code, MunioExitCode::PolicyRefused);

    // Wrong expected_anchor_id fails closed even when epoch keys and high-water match.
    let wrong_id_ctx = AnchorVerificationContext::new(
        &AlwaysAcceptVerifier,
        AnchorId::from_bytes([0xee; 32])?,
        CryptoProfile::HybridDefenseInDepth,
        suite,
        vec![(1, b1.clone()), (2, b2.clone())],
        sample_checkpoint_trust_policy(),
        epoch_policy,
        &sample_root,
    )?;
    out.clear();
    err.clear();
    let wrong_id_code = run_os_with_context(&args, Some(wrong_id_ctx), &mut out, &mut err);
    assert_eq!(wrong_id_code, MunioExitCode::ValidationError);

    // Full multi-epoch verify-log WITH --high-water succeeds cleanly.
    let full_ep_ctx = AnchorVerificationContext::new(
        &AlwaysAcceptVerifier,
        multi_anchor_id,
        CryptoProfile::HybridDefenseInDepth,
        suite,
        vec![(1, b1), (2, b2)],
        sample_checkpoint_trust_policy(),
        epoch_policy,
        &sample_root,
    )?;
    out.clear();
    err.clear();
    let ok_code = run_os_with_context(&args, Some(full_ep_ctx), &mut out, &mut err);
    assert_eq!(ok_code, MunioExitCode::Ok);
    let ok_text = String::from_utf8_lossy(&out);
    assert!(ok_text.contains("\"rollback_checked\":true"));

    Ok(())
}

#[cfg(unix)]
#[test]
fn anchor_init_missing_excluded_principals_and_opt_out_returns_usage_error()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new("anchor-init-usage-error")?;
    let anchor_dir = dir.path().join("anchor");

    // Text mode: exit code 2 (UsageError).
    let args_text = vec![
        OsString::from("anchor"),
        OsString::from("init"),
        OsString::from("--anchor-dir"),
        OsString::from(anchor_dir.to_string_lossy().as_ref()),
        OsString::from("--principal"),
        OsString::from("approver:alice"),
    ];
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code_text = run_os_with_context(&args_text, None, &mut out, &mut err);
    assert_eq!(code_text, MunioExitCode::UsageError);
    assert_eq!(code_text.code(), 2);
    let err_text = String::from_utf8_lossy(&err);
    assert!(err_text.contains("--exclude-principal"));
    assert!(err_text.contains("--allow-no-excluded-principals"));
    assert!(!anchor_dir.exists());

    // JSON mode: exit code 2 (UsageError) with machine reason "usage_error".
    let mut args_json = args_text;
    args_json.push(OsString::from("-o"));
    args_json.push(OsString::from("json"));
    out.clear();
    err.clear();
    let code_json = run_os_with_context(&args_json, None, &mut out, &mut err);
    assert_eq!(code_json, MunioExitCode::UsageError);
    assert_eq!(code_json.code(), 2);
    let out_json = String::from_utf8_lossy(&out);
    assert!(out_json.contains("\"status\":\"error\""));
    assert!(out_json.contains("\"reason\":\"usage_error\""));
    assert!(!anchor_dir.exists());

    // Default build fail-closed error formatting and exit mapping for
    // `BootstrapEmptyGovernanceDisabled`.
    let disabled_err = ApproverError::BootstrapEmptyGovernanceDisabled("feature disabled");
    assert!(disabled_err.to_string().contains("feature disabled"));
    assert_eq!(
        map_approver_error_exit(&disabled_err),
        MunioExitCode::PolicyRefused
    );
    assert_eq!(
        map_approver_error_reason(&disabled_err),
        "bootstrap_empty_governance_disabled"
    );

    Ok(())
}

#[cfg(unix)]
#[test]
fn effective_governance_keys_contract_across_trust_root_and_enforced_vs_bootstrap_modes()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new("effective-gov-keys-contract")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let anchor_keys = sample_full_suite_bound_keys();
    let bound_anchor_keys: Vec<BoundAnchorKey> = anchor_keys
        .iter()
        .map(BoundAnchorKey::from_trusted_key)
        .collect::<Result<_, _>>()?;
    let make_signing_keys = || -> Vec<munio_custody::sign::SigningComponentKey> {
        anchor_keys
            .iter()
            .map(|tk| munio_custody::sign::SigningComponentKey {
                algorithm: tk.algorithm.clone(),
                key_id: tk.key_id.clone(),
                secret_key: munio_custody::secret::SecretVec::new(vec![0x33u8; 32]),
            })
            .collect()
    };
    let keys_json = format!(
        "[{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"anc-1\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"anc-2\",\"public_key_hex\":\"{}\"}}]",
        test_pk_hex("ed25519", 0xaa),
        test_pk_hex("ml-dsa-65", 0x11),
        test_pk_hex("slh-dsa-sha2-192s", 0x55),
    );
    let disjoint_root_keys = vec![
        TrustedComponentKey {
            algorithm: String::from("ed25519"),
            key_id: String::from("root-0"),
            public_key: test_pk_bytes("ed25519", 0x71),
        },
        TrustedComponentKey {
            algorithm: String::from("ml-dsa-65"),
            key_id: String::from("root-1"),
            public_key: test_pk_bytes("ml-dsa-65", 0x72),
        },
        TrustedComponentKey {
            algorithm: String::from("slh-dsa-sha2-192s"),
            key_id: String::from("root-2"),
            public_key: test_pk_bytes("slh-dsa-sha2-192s", 0x73),
        },
    ];
    let disjoint_root_json = format!(
        "{{\"governance_suite\":\"{}\",\"root_epoch\":1,\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"root-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"root-1\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"root-2\",\"public_key_hex\":\"{}\"}}]}}",
        suite.as_str(),
        test_pk_hex("ed25519", 0x71),
        test_pk_hex("ml-dsa-65", 0x72),
        test_pk_hex("slh-dsa-sha2-192s", 0x73),
    );
    let overlapping_root_json = format!(
        "{{\"governance_suite\":\"{}\",\"root_epoch\":1,\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"root-1\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"root-2\",\"public_key_hex\":\"{}\"}}]}}",
        suite.as_str(),
        test_pk_hex("ed25519", 0xaa),
        test_pk_hex("ml-dsa-65", 0x82),
        test_pk_hex("slh-dsa-sha2-192s", 0x83),
    );

    let tc_empty_no_root = dir.path().join("tc-empty-no-root.json");
    let tc_empty_no_root_json = format!(
        "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":{keys_json}}}],\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
        suite.as_str(),
    );
    write_restricted_file(&tc_empty_no_root, tc_empty_no_root_json.as_bytes())?;

    let tc_empty_disjoint_root = dir.path().join("tc-empty-disjoint-root.json");
    let tc_empty_disjoint_root_json = format!(
        "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":{keys_json}}}],\"governance_keys\":[],\"governance_trust_root\":{disjoint_root_json},\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
        suite.as_str(),
    );
    write_restricted_file(
        &tc_empty_disjoint_root,
        tc_empty_disjoint_root_json.as_bytes(),
    )?;

    let tc_empty_overlap_root = dir.path().join("tc-empty-overlap-root.json");
    let tc_empty_overlap_root_json = format!(
        "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":{keys_json}}}],\"governance_keys\":[],\"governance_trust_root\":{overlapping_root_json},\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
        suite.as_str(),
    );
    write_restricted_file(
        &tc_empty_overlap_root,
        tc_empty_overlap_root_json.as_bytes(),
    )?;

    // Prepare an enforced-separation anchor directory bound to the disjoint governance trust root.
    let enforced_dir = dir.path().join("anchor-enforced");
    let enforced_hwm_dir = dir.path().join("hwm-enforced");
    let enforced_hwm = std::sync::Arc::new(FileTenantHighWaterStore::create(&enforced_hwm_dir)?);
    let loaded_disjoint = load_trust_config(&tc_empty_disjoint_root)?;
    let disjoint_root_binding = loaded_disjoint
        .governance_trust_root_binding
        .ok_or("expected governance trust root binding")?;
    let enforced_cfg =
        ApproverPrincipalConfig::new(pid("approver:alice")?, vec![pid("server:prod")?])?
            .with_bound_epoch_anchor_keys(vec![(1, bound_anchor_keys.clone())])?
            .with_bound_trusted_governance_keys(&disjoint_root_keys)?
            .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
            .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?
            .with_bound_governance_trust_root(BoundGovernanceTrustRoot::from_binding(
                &disjoint_root_binding,
            ));
    let authority_enforced = AnchorAuthorityConfig::new(suite, make_signing_keys())
        .with_excluded_governance_keys(disjoint_root_keys)
        .with_high_water_store(enforced_hwm)
        .with_tail_authenticator(
            munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, anchor_keys.clone())],
                std::sync::Arc::new(AlwaysAcceptVerifier),
            )
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1))
            .with_expected_trust_root(disjoint_root_binding),
        );
    let mut enforced_host = ApproverAnchorHost::open(
        &enforced_dir,
        enforced_cfg,
        authority_enforced,
        AlwaysAcceptSigner,
    )?;
    let tenant_id = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
    let _ = enforced_host.authority_mut().append_checkpoint(
        munio_trust_anchor::AnchoredFloorRecord {
            tenant_id: tenant_id.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: munio_kernel::trust::FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 1,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x41; 64]),
            prev_checkpoint_digest: munio_trust_anchor::GENESIS_PREV_DIGEST,
        },
    )?;
    drop(enforced_host);
    let enforced_anchor_id = read_anchor_id_from_dir(&enforced_dir)?;

    let run_verify = |anchor_root: &Path,
                      anchor_id: AnchorId,
                      tc: &Path,
                      expected_root: Option<&GovernanceTrustRootBinding>| {
        let args = vec![
            OsString::from("anchor"),
            OsString::from("verify-log"),
            OsString::from("--anchor-dir"),
            OsString::from(anchor_root.to_string_lossy().as_ref()),
            OsString::from("--tenant"),
            OsString::from("0193a8b2-7c4d-7e01-8a9b-0123456789ab"),
            OsString::from("--trust-config"),
            OsString::from(tc.to_string_lossy().as_ref()),
            OsString::from("--no-rollback-check"),
        ];
        let ctx = match expected_root {
            Some(binding) => AnchorVerificationContext::new(
                &AlwaysAcceptVerifier,
                anchor_id,
                CryptoProfile::HybridDefenseInDepth,
                suite,
                vec![(1, bound_anchor_keys.clone())],
                sample_checkpoint_trust_policy(),
                KeySetEpochPolicy::Exact(1),
                binding,
            ),
            None => AnchorVerificationContext::new_bootstrap_without_trust_root(
                &AlwaysAcceptVerifier,
                anchor_id,
                CryptoProfile::HybridDefenseInDepth,
                suite,
                vec![(1, bound_anchor_keys.clone())],
                sample_checkpoint_trust_policy(),
                KeySetEpochPolicy::Exact(1),
            ),
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        match ctx {
            Ok(c) => run_os_with_context(&args, Some(c), &mut out, &mut err),
            Err(_) => MunioExitCode::GeneralError,
        }
    };

    // 1. Empty explicit governance_keys + no trust root: rejected under enforced separation.
    assert_eq!(
        run_verify(
            &enforced_dir,
            enforced_anchor_id,
            &tc_empty_no_root,
            Some(&disjoint_root_binding),
        ),
        MunioExitCode::ValidationError
    );

    // 2. Empty explicit governance_keys + disjoint trust root: accepted under enforced separation.
    assert_eq!(
        run_verify(
            &enforced_dir,
            enforced_anchor_id,
            &tc_empty_disjoint_root,
            Some(&disjoint_root_binding),
        ),
        MunioExitCode::Ok
    );

    // 3. Empty explicit governance_keys + overlapping trust root: rejected under enforced separation.
    assert_eq!(
        run_verify(
            &enforced_dir,
            enforced_anchor_id,
            &tc_empty_overlap_root,
            Some(&disjoint_root_binding),
        ),
        MunioExitCode::PolicyRefused
    );

    // 4. Default builds refuse on-disk `governance_separation_enforced: false` and
    //    `validate_trust_config_keys(..., false)` fail-closed; opt-in builds allow bootstrap.
    #[cfg(not(feature = "bootstrap-empty-governance"))]
    {
        let loaded_empty = load_trust_config(&tc_empty_no_root)?;
        assert!(matches!(
            validate_trust_config_keys(&loaded_empty, false),
            Err(ApproverError::BootstrapEmptyGovernanceDisabled(_))
        ));
        let binding_path = enforced_dir.join(APPROVER_PRINCIPAL_FILE);
        let raw_binding = fs::read_to_string(&binding_path)?;
        let tampered = raw_binding.replacen(
            "\"governance_separation_enforced\":true",
            "\"governance_separation_enforced\":false",
            1,
        );
        assert!(matches!(
            parse_principal_policy(&tampered),
            Err(ApproverError::BootstrapEmptyGovernanceDisabled(_))
        ));
    }

    #[cfg(feature = "bootstrap-empty-governance")]
    {
        let bootstrap_dir = dir.path().join("anchor-bootstrap");
        let bootstrap_hwm_dir = dir.path().join("hwm-bootstrap");
        let bootstrap_hwm =
            std::sync::Arc::new(FileTenantHighWaterStore::create(&bootstrap_hwm_dir)?);
        let bootstrap_cfg =
            ApproverPrincipalConfig::new(pid("approver:bob")?, vec![pid("server:prod")?])?
                .with_bound_epoch_anchor_keys(vec![(1, bound_anchor_keys.clone())])?
                .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
                .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?
                .with_bootstrap_allow_empty_governance_keys();
        let authority_bootstrap = AnchorAuthorityConfig::new(suite, make_signing_keys())
            .with_bootstrap_empty_governance_keys()
            .with_high_water_store(bootstrap_hwm)
            .with_tail_authenticator(
                munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                    vec![EpochTrustedKeys::new(1, anchor_keys)],
                    std::sync::Arc::new(AlwaysAcceptVerifier),
                )
                .with_checkpoint_trust_binding(1, 1)
                .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
            );
        let mut bootstrap_host = ApproverAnchorHost::open(
            &bootstrap_dir,
            bootstrap_cfg,
            authority_bootstrap,
            AlwaysAcceptSigner,
        )?;
        let _ = bootstrap_host.authority_mut().append_checkpoint(
            munio_trust_anchor::AnchoredFloorRecord {
                tenant_id,
                trust_root_id: 1,
                role_id: 1,
                sequence: 1,
                floors: munio_kernel::trust::FloorVector {
                    trust_floor: 1,
                    revocation_epoch: 1,
                    profile_epoch: 1,
                    recovery_generation: 0,
                },
                key_set_epoch: 1,
                state_digest: Sha512Digest::from_bytes([0x41; 64]),
                prev_checkpoint_digest: munio_trust_anchor::GENESIS_PREV_DIGEST,
            },
        )?;
        drop(bootstrap_host);
        let bootstrap_anchor_id = read_anchor_id_from_dir(&bootstrap_dir)?;

        assert_eq!(
            run_verify(&bootstrap_dir, bootstrap_anchor_id, &tc_empty_no_root, None),
            MunioExitCode::Ok
        );
        assert_eq!(
            run_verify(
                &bootstrap_dir,
                bootstrap_anchor_id,
                &tc_empty_overlap_root,
                None,
            ),
            MunioExitCode::PolicyRefused
        );
    }

    Ok(())
}

#[test]
fn usage_text_advertises_bootstrap_flag_only_when_feature_enabled() {
    let expected = cfg!(feature = "bootstrap-empty-governance");
    assert_eq!(
        usage_text(false).contains("--bootstrap-allow-empty-governance-keys"),
        expected
    );
    assert_eq!(
        usage_text(true).contains("--bootstrap-allow-empty-governance-keys"),
        expected
    );
}

#[test]
fn principal_config_bootstrap_toggle_updates_governance_separation_accessor()
-> Result<(), Box<dyn std::error::Error>> {
    let authority = pid("approver:bootstrap-toggle")?;
    let excluded = pid("server:prod")?;
    let enforced = ApproverPrincipalConfig::new(authority.clone(), vec![excluded.clone()])?;
    assert!(enforced.governance_separation_enforced());
    let bootstrap = enforced.with_bootstrap_allow_empty_governance_keys();
    assert!(!bootstrap.governance_separation_enforced());
    assert_eq!(bootstrap.authority_principal(), &authority);
    assert!(bootstrap.excluded_principals().contains(&excluded));
    Ok(())
}

#[cfg(unix)]
#[test]
fn directory_custody_failures_emit_corrupt_log_reason_uniformly_across_commands()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new("approver-dir-custody-reason")?;
    let real_anchor = dir.path().join("real-anchor");
    let symlink_anchor = dir.path().join("symlink-anchor");
    let tc_path = dir.path().join("trust.json");
    let tenant = "0193a8b2-7c4d-7e01-8a9b-0123456789aa";
    let tc_json = format!(
        "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"anc-1\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"anc-2\",\"public_key_hex\":\"{}\"}}]}}],\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"gov-0\",\"public_key_hex\":\"{}\"}}],\"governance_trust_root\":{},\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n",
        test_pk_hex("ed25519", 0x10),
        test_pk_hex("ml-dsa-65", 0x11),
        test_pk_hex("slh-dsa-sha2-192s", 0x12),
        test_pk_hex("ed25519", 0x00),
        sample_governance_trust_root_json(),
    );
    write_restricted_file(&tc_path, tc_json.as_bytes())?;
    let tc_str = tc_path.to_string_lossy().into_owned();
    let real_str = real_anchor.to_string_lossy().into_owned();
    let (init_code, _, _) = run_cli(&[
        "anchor",
        "init",
        "--anchor-dir",
        &real_str,
        "--principal",
        "anchor:custody-01",
        "--allow-no-excluded-principals",
        "--trust-config",
        &tc_str,
        "-o",
        "json",
    ]);
    assert_eq!(init_code, MunioExitCode::Ok);
    std::os::unix::fs::symlink(&real_anchor, &symlink_anchor)?;
    let sym_str = symlink_anchor.to_string_lossy().into_owned();

    // Symlinked anchor directory must report `trust_anchor_corrupt_log` uniformly across all
    // four commands (init, status, inspect-log, verify-log).
    let (c_init, out_init, _) = run_cli(&[
        "anchor",
        "init",
        "--anchor-dir",
        &sym_str,
        "--principal",
        "anchor:custody-01",
        "--allow-no-excluded-principals",
        "--trust-config",
        &tc_str,
        "-o",
        "json",
    ]);
    assert_eq!(c_init, MunioExitCode::ValidationError);
    assert!(out_init.contains("\"reason\":\"trust_anchor_corrupt_log\""));

    let (c_status, out_status, _) =
        run_cli(&["anchor", "status", "--anchor-dir", &sym_str, "-o", "json"]);
    assert_eq!(c_status, MunioExitCode::ValidationError);
    assert!(out_status.contains("\"reason\":\"trust_anchor_corrupt_log\""));

    let (c_inspect, out_inspect, _) = run_cli(&[
        "anchor",
        "inspect-log",
        "--anchor-dir",
        &sym_str,
        "--tenant",
        tenant,
        "-o",
        "json",
    ]);
    assert_eq!(c_inspect, MunioExitCode::ValidationError);
    assert!(out_inspect.contains("\"reason\":\"trust_anchor_corrupt_log\""));

    let mut verify_out = Vec::new();
    let mut verify_err = Vec::new();
    let verify_args = vec![
        OsString::from("anchor"),
        OsString::from("verify-log"),
        OsString::from("--anchor-dir"),
        OsString::from(&sym_str),
        OsString::from("--tenant"),
        OsString::from(tenant),
        OsString::from("--trust-config"),
        OsString::from(&tc_str),
        OsString::from("--no-rollback-check"),
        OsString::from("-o"),
        OsString::from("json"),
    ];
    assert_eq!(
        run_os_with_default_verifier(
            &verify_args,
            &AlwaysAcceptVerifier,
            &mut verify_out,
            &mut verify_err,
        ),
        MunioExitCode::ValidationError
    );
    assert!(
        String::from_utf8_lossy(&verify_out).contains("\"reason\":\"trust_anchor_corrupt_log\"")
    );

    // Conversely, a principal-binding file custody defect (symlinked `.munio-approver-principal`)
    // inside a valid anchor directory still reports `corrupt_principal_binding`.
    let decoy = dir.path().join("decoy-principal");
    write_restricted_file(&decoy, b"{}\n")?;
    let principal_path = real_anchor.join(APPROVER_PRINCIPAL_FILE);
    fs::remove_file(&principal_path)?;
    std::os::unix::fs::symlink(&decoy, &principal_path)?;

    let (c_bad_binding, out_bad_binding, _) =
        run_cli(&["anchor", "status", "--anchor-dir", &real_str, "-o", "json"]);
    assert_eq!(c_bad_binding, MunioExitCode::ValidationError);
    assert!(out_bad_binding.contains("\"reason\":\"corrupt_principal_binding\""));

    Ok(())
}

#[test]
fn mandatory_governance_trust_root_api_and_bootstrap_constructors_portable()
-> Result<(), Box<dyn std::error::Error>> {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let k1 = sample_full_suite_bound_keys();
    let b1: Vec<BoundAnchorKey> = k1
        .iter()
        .map(BoundAnchorKey::from_trusted_key)
        .collect::<Result<_, _>>()?;
    let root = sample_governance_trust_root_binding()?;

    // Error Display, exit-code, and machine-readable reason for UnboundGovernanceTrustRoot.
    let err = ApproverError::UnboundGovernanceTrustRoot;
    assert!(err.to_string().contains("governance trust root"));
    assert_eq!(map_approver_error_exit(&err), MunioExitCode::PolicyRefused);
    assert_eq!(
        map_approver_error_reason(&err),
        "unbound_governance_trust_root"
    );

    // Enforced principal config without bound governance_trust_root fails closed on
    // verify_governance_trust_root(None) and verify_governance_trust_root(Some(_)).
    let enforced_no_root =
        ApproverPrincipalConfig::new(pid("anchor:gov-req-1")?, [pid("mgmt:gov-req-1")?])?
            .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, k1.clone())])?
            .with_bound_trusted_governance_keys(&[sample_single_bound_governance_key()])?
            .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
            .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;
    assert_eq!(
        enforced_no_root.verify_governance_trust_root(None),
        Err(ApproverError::UnboundGovernanceTrustRoot)
    );
    assert_eq!(
        enforced_no_root.verify_governance_trust_root(Some(&root)),
        Err(ApproverError::TrustConfigGovernanceTrustRootMismatch)
    );

    // Enforced principal config WITH bound governance_trust_root accepts matching binding and
    // rejects omitted binding.
    let mut unenforced_no_root = enforced_no_root.clone();
    unenforced_no_root.governance_separation_enforced = false;
    assert_eq!(
        unenforced_no_root.verify_governance_trust_root(None),
        Ok(())
    );
    assert_eq!(
        unenforced_no_root.verify_governance_trust_root(Some(&root)),
        Err(ApproverError::TrustConfigGovernanceTrustRootMismatch)
    );

    let enforced_with_root = enforced_no_root
        .with_bound_governance_trust_root(BoundGovernanceTrustRoot::from_binding(&root));
    assert_eq!(
        enforced_with_root.verify_governance_trust_root(Some(&root)),
        Ok(())
    );
    assert_eq!(
        enforced_with_root.verify_governance_trust_root(None),
        Err(ApproverError::TrustConfigGovernanceTrustRootMismatch)
    );

    // Bootstrap-only constructors create contexts with expected_trust_root == None, and
    // with_expected_trust_root pins it explicitly.
    let boot_ctx = AnchorVerificationContext::new_bootstrap_without_trust_root(
        &AlwaysAcceptVerifier,
        sample_anchor_id()?,
        CryptoProfile::HybridDefenseInDepth,
        suite,
        vec![(1, b1)],
        sample_checkpoint_trust_policy(),
        sample_key_set_epoch_policy(),
    )?;
    assert!(boot_ctx.expected_trust_root.is_none());
    let pinned_boot_ctx = boot_ctx.with_expected_trust_root(&root);
    assert_eq!(pinned_boot_ctx.expected_trust_root, Some(&root));

    let boot_epoch_ctx =
        AnchorVerificationContext::new_with_epoch_trusted_keys_bootstrap_without_trust_root(
            &AlwaysAcceptVerifier,
            sample_anchor_id()?,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            &[EpochTrustedKeys::new(1, k1)],
            sample_checkpoint_trust_policy(),
            sample_key_set_epoch_policy(),
        )?;
    assert!(boot_epoch_ctx.expected_trust_root.is_none());
    assert_eq!(
        boot_epoch_ctx
            .with_expected_trust_root(&root)
            .expected_trust_root,
        Some(&root)
    );

    // Usage text contract: both standalone and verifier usage lines advertise exit code 3 for
    // missing/empty tenant logs as well as missing/malformed trust config.
    let expected_exit3 = "  3  validation error (missing or malformed trust config, corrupt binding, unsafe ancestor permissions, missing/empty or invalid/tampered tenant log)\n";
    assert!(STANDALONE_USAGE.contains(expected_exit3));
    assert!(VERIFIER_USAGE.contains(expected_exit3));

    Ok(())
}

#[cfg(unix)]
#[test]
fn enforced_governance_trust_root_omission_exit_code3_and_authenticated_verify_log_outputs()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new("munio-approver-gov-root-verify-out")?;
    let anchor_dir = dir.path().join("anchor");
    let hw_dir = dir.path().join("highwater");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let anchor_keys = sample_full_suite_bound_keys();
    let gov_keys = sample_governance_trust_root_keys();
    let gov_root = sample_governance_trust_root_binding()?;
    let bound_gov_root = BoundGovernanceTrustRoot::from_binding(&gov_root);

    let signing_keys: Vec<munio_custody::sign::SigningComponentKey> = suite
        .component_algorithms()
        .iter()
        .enumerate()
        .map(|(idx, &alg)| munio_custody::sign::SigningComponentKey {
            algorithm: String::from(alg),
            key_id: format!("anc-{idx}"),
            secret_key: munio_custody::secret::SecretVec::new(vec![0x33u8; 32]),
        })
        .collect();
    let hw_store: std::sync::Arc<dyn munio_trust_anchor::TenantHighWaterStore> =
        std::sync::Arc::new(FileTenantHighWaterStore::create(&hw_dir)?);
    let pcfg = ApproverPrincipalConfig::new(pid("anchor:auth-out-1")?, [pid("mgmt:auth-out-1")?])?
        .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, anchor_keys.clone())])?
        .with_bound_trusted_governance_keys(&gov_keys)?
        .with_bound_governance_trust_root(bound_gov_root)
        .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
        .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;
    let auth_cfg = AnchorAuthorityConfig::new(suite, signing_keys)
        .with_high_water_store(hw_store)
        .with_excluded_governance_keys(gov_keys.clone())
        .with_tail_authenticator(
            munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, anchor_keys.clone())],
                std::sync::Arc::new(AlwaysAcceptVerifier),
            )
            .with_expected_trust_root(gov_root)
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
        );
    let mut host = ApproverAnchorHost::open(&anchor_dir, pcfg, auth_cfg, AlwaysAcceptSigner)?;
    let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ee")?;
    let _ = host
        .authority_mut()
        .append_checkpoint(munio_trust_anchor::AnchoredFloorRecord {
            tenant_id: tenant.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: munio_kernel::trust::FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 0,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x77; 64]),
            prev_checkpoint_digest: munio_trust_anchor::GENESIS_PREV_DIGEST,
        })?;
    drop(host);

    let tc_path = dir.path().join("trust.json");
    write_restricted_file(&tc_path, sample_trust_config_json().as_bytes())?;
    let anchor_str = anchor_dir.to_string_lossy().into_owned();
    let hw_str = hw_dir.to_string_lossy().into_owned();
    let tc_str = tc_path.to_string_lossy().into_owned();

    // 1. Omitting governance_trust_root in BOTH --trust-config and verification context on an
    //    enforced anchor MUST fail closed with PolicyRefused (invalid_verification_context).
    let tc_no_root_path = dir.path().join("trust-no-root.json");
    let tc_no_root_json = format!(
        "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"anc-1\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"anc-2\",\"public_key_hex\":\"{}\"}}]}}],\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"gov-0\",\"public_key_hex\":\"{}\"}}],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n",
        test_pk_hex("ed25519", 0xaa),
        test_pk_hex("ml-dsa-65", 0x11),
        test_pk_hex("slh-dsa-sha2-192s", 0x55),
        test_pk_hex("ed25519", 0x00),
    );
    write_restricted_file(&tc_no_root_path, tc_no_root_json.as_bytes())?;
    let tc_no_root_str = tc_no_root_path.to_string_lossy().into_owned();

    let boot_ctx =
        AnchorVerificationContext::new_with_epoch_trusted_keys_bootstrap_without_trust_root(
            &AlwaysAcceptVerifier,
            read_anchor_id_from_dir(&anchor_dir)?,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            &[EpochTrustedKeys::new(1, anchor_keys.clone())],
            sample_checkpoint_trust_policy(),
            sample_key_set_epoch_policy(),
        )?;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let dual_omit_code = run_os_with_context(
        &[
            OsString::from("anchor"),
            OsString::from("verify-log"),
            OsString::from("--anchor-dir"),
            OsString::from(&anchor_str),
            OsString::from("--tenant"),
            OsString::from(tenant.as_str()),
            OsString::from("--trust-config"),
            OsString::from(&tc_no_root_str),
            OsString::from("--no-rollback-check"),
            OsString::from("-o"),
            OsString::from("json"),
        ],
        Some(boot_ctx),
        &mut out,
        &mut err,
    );
    assert_eq!(dual_omit_code, MunioExitCode::PolicyRefused);
    assert!(String::from_utf8_lossy(&out).contains("\"reason\":\"invalid_verification_context\""));

    // 1b. Providing governance_trust_root in --trust-config while the host verification
    //     context omits expected_trust_root MUST fail closed with InvalidVerificationContext.
    let boot_ctx_for_some_none =
        AnchorVerificationContext::new_with_epoch_trusted_keys_bootstrap_without_trust_root(
            &AlwaysAcceptVerifier,
            read_anchor_id_from_dir(&anchor_dir)?,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            &[EpochTrustedKeys::new(1, anchor_keys.clone())],
            sample_checkpoint_trust_policy(),
            sample_key_set_epoch_policy(),
        )?;
    out.clear();
    err.clear();
    let some_none_code = run_os_with_context(
        &[
            OsString::from("anchor"),
            OsString::from("verify-log"),
            OsString::from("--anchor-dir"),
            OsString::from(&anchor_str),
            OsString::from("--tenant"),
            OsString::from(tenant.as_str()),
            OsString::from("--trust-config"),
            OsString::from(&tc_str),
            OsString::from("--no-rollback-check"),
            OsString::from("-o"),
            OsString::from("json"),
        ],
        Some(boot_ctx_for_some_none),
        &mut out,
        &mut err,
    );
    assert_eq!(some_none_code, MunioExitCode::PolicyRefused);
    let some_none_out = String::from_utf8_lossy(&out);
    assert!(some_none_out.contains("\"reason\":\"invalid_verification_context\""));
    assert!(some_none_out.contains("authenticated verification requires expected_trust_root"));

    // 2. Enforced `anchor init` rejects --trust-config that has governance_keys but omits
    //    governance_trust_root without creating the anchor directory.
    let uninit_dir = dir.path().join("uninit-no-root");
    let uninit_str = uninit_dir.to_string_lossy().into_owned();
    let (init_code, init_out, _) = run_cli(&[
        "anchor",
        "init",
        "--anchor-dir",
        &uninit_str,
        "--principal",
        "anchor:no-root-1",
        "--exclude-principal",
        "mgmt:no-root-1",
        "--trust-config",
        &tc_no_root_str,
        "-o",
        "json",
    ]);
    assert_eq!(init_code, MunioExitCode::ValidationError);
    assert!(init_out.contains("\"reason\":\"invalid_trust_config\""));
    assert!(!uninit_dir.exists());

    // 3. Exit code 3 contract for missing --trust-config, missing tenant log, and empty tenant
    //    log in both text and JSON modes.
    let missing_tc = dir.path().join("does-not-exist.json");
    let missing_tc_str = missing_tc.to_string_lossy().into_owned();
    let missing_tenant = "0193a8b2-7c4d-7e01-8a9b-0123456789ef";
    let empty_tenant = "0193a8b2-7c4d-7e01-8a9b-0123456789fd";
    let empty_log_path = anchor_dir
        .join("tenants")
        .join(format!("{empty_tenant}.anchor.log"));
    write_restricted_file(&empty_log_path, b"")?;

    for (format_flag, tc_arg, tenant_arg, expected_reason) in [
        (
            "json",
            missing_tc_str.as_str(),
            tenant.as_str(),
            "invalid_trust_config",
        ),
        ("text", missing_tc_str.as_str(), tenant.as_str(), ""),
        (
            "json",
            tc_str.as_str(),
            missing_tenant,
            "tenant_log_missing",
        ),
        ("text", tc_str.as_str(), missing_tenant, ""),
        ("json", tc_str.as_str(), empty_tenant, "tenant_log_empty"),
        ("text", tc_str.as_str(), empty_tenant, ""),
    ] {
        out.clear();
        err.clear();
        let code = run_os_with_default_verifier(
            &[
                OsString::from("anchor"),
                OsString::from("verify-log"),
                OsString::from("--anchor-dir"),
                OsString::from(&anchor_str),
                OsString::from("--tenant"),
                OsString::from(tenant_arg),
                OsString::from("--trust-config"),
                OsString::from(tc_arg),
                OsString::from("--no-rollback-check"),
                OsString::from("-o"),
                OsString::from(format_flag),
            ],
            &AlwaysAcceptVerifier,
            &mut out,
            &mut err,
        );
        assert_eq!(code, MunioExitCode::ValidationError);
        if format_flag == "json" {
            assert!(
                String::from_utf8_lossy(&out)
                    .contains(&format!("\"reason\":\"{expected_reason}\"")),
                "unexpected JSON output: {}",
                String::from_utf8_lossy(&out)
            );
        }
    }

    // 4. Authenticated verify-log text & JSON outputs explicitly emit
    //    authenticated, verified (strictly matching rollback_checked),
    //    governance_separation_enforced, non-overlapping verification_mode,
    //    and pinned_governance_trust_root_digest (both with --high-water and --no-rollback-check).
    let expected_digest = gov_root.keyset_digest().to_hex();
    for (mode_args, expected_rollback_checked) in [
        (vec!["--no-rollback-check"], false),
        (vec!["--high-water", hw_str.as_str()], true),
    ] {
        // Text mode.
        out.clear();
        err.clear();
        let mut text_args = vec![
            OsString::from("anchor"),
            OsString::from("verify-log"),
            OsString::from("--anchor-dir"),
            OsString::from(&anchor_str),
            OsString::from("--tenant"),
            OsString::from(tenant.as_str()),
            OsString::from("--trust-config"),
            OsString::from(&tc_str),
        ];
        for a in &mode_args {
            text_args.push(OsString::from(a));
        }
        let code =
            run_os_with_default_verifier(&text_args, &AlwaysAcceptVerifier, &mut out, &mut err);
        assert_eq!(
            code,
            MunioExitCode::Ok,
            "err={}",
            String::from_utf8_lossy(&err)
        );
        let text_out = String::from_utf8_lossy(&out);
        let expected_mode = authenticated_verification_mode(true, expected_rollback_checked);
        assert!(text_out.contains("authenticated=true"));
        assert!(text_out.contains("governance_separation_enforced=true"));
        assert!(text_out.contains(&format!("verification_mode={expected_mode}")));
        if expected_rollback_checked {
            assert!(text_out.starts_with("verified principal="));
            assert!(
                !text_out
                    .contains("verification_mode=authenticated_governed_without_rollback_check")
            );
        } else {
            assert!(text_out.starts_with("rollback_unchecked principal="));
            assert!(!text_out.starts_with("verified"));
        }
        assert!(text_out.contains(&format!(
            "pinned_governance_trust_root_digest={expected_digest}"
        )));

        // JSON mode.
        out.clear();
        err.clear();
        let mut json_args = text_args;
        json_args.push(OsString::from("-o"));
        json_args.push(OsString::from("json"));
        let code =
            run_os_with_default_verifier(&json_args, &AlwaysAcceptVerifier, &mut out, &mut err);
        assert_eq!(
            code,
            MunioExitCode::Ok,
            "err={}",
            String::from_utf8_lossy(&err)
        );
        let json_out = String::from_utf8_lossy(&out);
        assert!(json_out.contains("\"authenticated\":true"));
        assert!(json_out.contains(&format!("\"verified\":{expected_rollback_checked}")));
        assert!(json_out.contains("\"governance_separation_enforced\":true"));
        assert!(json_out.contains(&format!("\"verification_mode\":\"{expected_mode}\"")));
        assert!(json_out.contains(&format!("\"rollback_checked\":{expected_rollback_checked}")));
        assert!(json_out.contains(&format!(
            "\"pinned_governance_trust_root_digest\":\"{expected_digest}\""
        )));
    }

    // 5. Under bootstrap-empty-governance feature, bootstrap anchors emit
    //    governance_separation_enforced=false and authenticated_bootstrap_* verification_mode
    //    in both --high-water and --no-rollback-check modes, both when omitting a governance
    //    trust root and when binding an explicit governance trust root.
    #[cfg(feature = "bootstrap-empty-governance")]
    {
        let boot_anchor_dir = dir.path().join("boot-anchor");
        let boot_hw_dir = dir.path().join("boot-hw");
        let boot_hw_store: std::sync::Arc<dyn munio_trust_anchor::TenantHighWaterStore> =
            std::sync::Arc::new(FileTenantHighWaterStore::create(&boot_hw_dir)?);
        let make_boot_signing_keys = || -> Vec<munio_custody::sign::SigningComponentKey> {
            suite
                .component_algorithms()
                .iter()
                .enumerate()
                .map(|(idx, &alg)| munio_custody::sign::SigningComponentKey {
                    algorithm: String::from(alg),
                    key_id: format!("anc-{idx}"),
                    secret_key: munio_custody::secret::SecretVec::new(vec![0x33u8; 32]),
                })
                .collect()
        };
        let boot_pcfg =
            ApproverPrincipalConfig::new(pid("anchor:boot-out-1")?, [pid("mgmt:boot-out-1")?])?
                .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, anchor_keys.clone())])?
                .with_bootstrap_allow_empty_governance_keys()
                .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
                .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;
        let boot_auth_cfg = AnchorAuthorityConfig::new(suite, make_boot_signing_keys())
            .with_high_water_store(boot_hw_store)
            .with_bootstrap_empty_governance_keys()
            .with_tail_authenticator(
                munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                    vec![EpochTrustedKeys::new(1, anchor_keys.clone())],
                    std::sync::Arc::new(AlwaysAcceptVerifier),
                )
                .with_checkpoint_trust_binding(1, 1)
                .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
            );
        let mut boot_host = ApproverAnchorHost::open(
            &boot_anchor_dir,
            boot_pcfg,
            boot_auth_cfg,
            AlwaysAcceptSigner,
        )?;
        let _ = boot_host.authority_mut().append_checkpoint(
            munio_trust_anchor::AnchoredFloorRecord {
                tenant_id: tenant.clone(),
                trust_root_id: 1,
                role_id: 1,
                sequence: 1,
                floors: munio_kernel::trust::FloorVector {
                    trust_floor: 1,
                    revocation_epoch: 1,
                    profile_epoch: 0,
                    recovery_generation: 0,
                },
                key_set_epoch: 1,
                state_digest: Sha512Digest::from_bytes([0x88; 64]),
                prev_checkpoint_digest: munio_trust_anchor::GENESIS_PREV_DIGEST,
            },
        )?;
        drop(boot_host);

        let boot_tc_path = dir.path().join("boot-tc.json");
        let boot_tc_json = format!(
            "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"ml-dsa-65\",\"key_id\":\"anc-1\",\"public_key_hex\":\"{}\"}},{{\"algorithm\":\"slh-dsa-sha2-192s\",\"key_id\":\"anc-2\",\"public_key_hex\":\"{}\"}}]}}],\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}}\n",
            test_pk_hex("ed25519", 0xaa),
            test_pk_hex("ml-dsa-65", 0x11),
            test_pk_hex("slh-dsa-sha2-192s", 0x55),
        );
        write_restricted_file(&boot_tc_path, boot_tc_json.as_bytes())?;
        let boot_anchor_str = boot_anchor_dir.to_string_lossy().into_owned();
        let boot_hw_str = boot_hw_dir.to_string_lossy().into_owned();
        let boot_tc_str = boot_tc_path.to_string_lossy().into_owned();

        // inspect-log also surfaces governance_separation_enforced=false on bootstrap anchors.
        for fmt in ["text", "json"] {
            out.clear();
            err.clear();
            let code = run_os_with_context(
                &[
                    OsString::from("anchor"),
                    OsString::from("inspect-log"),
                    OsString::from("--anchor-dir"),
                    OsString::from(&boot_anchor_str),
                    OsString::from("--tenant"),
                    OsString::from(tenant.as_str()),
                    OsString::from("-o"),
                    OsString::from(fmt),
                ],
                None,
                &mut out,
                &mut err,
            );
            assert_eq!(code, MunioExitCode::Ok);
            let rendered = String::from_utf8_lossy(&out);
            if fmt == "text" {
                assert!(rendered.contains("governance_separation_enforced=false"));
            } else {
                assert!(rendered.contains("\"governance_separation_enforced\":false"));
            }
        }

        for (mode_args, rollback_checked) in [
            (vec!["--no-rollback-check"], false),
            (vec!["--high-water", boot_hw_str.as_str()], true),
        ] {
            let expected_mode = authenticated_verification_mode(false, rollback_checked);
            for fmt in ["text", "json"] {
                out.clear();
                err.clear();
                let ctx =
                        AnchorVerificationContext::new_with_epoch_trusted_keys_bootstrap_without_trust_root(
                            &AlwaysAcceptVerifier,
                            read_anchor_id_from_dir(&boot_anchor_dir)?,
                            CryptoProfile::HybridDefenseInDepth,
                            suite,
                            &[EpochTrustedKeys::new(1, anchor_keys.clone())],
                            sample_checkpoint_trust_policy(),
                            sample_key_set_epoch_policy(),
                        )?;
                let mut args = vec![
                    OsString::from("anchor"),
                    OsString::from("verify-log"),
                    OsString::from("--anchor-dir"),
                    OsString::from(&boot_anchor_str),
                    OsString::from("--tenant"),
                    OsString::from(tenant.as_str()),
                    OsString::from("--trust-config"),
                    OsString::from(&boot_tc_str),
                ];
                for a in &mode_args {
                    args.push(OsString::from(a));
                }
                args.push(OsString::from("-o"));
                args.push(OsString::from(fmt));
                let code = run_os_with_context(&args, Some(ctx), &mut out, &mut err);
                assert_eq!(
                    code,
                    MunioExitCode::Ok,
                    "out={}",
                    String::from_utf8_lossy(&out)
                );
                let rendered = String::from_utf8_lossy(&out);
                assert!(!rendered.contains("pinned_governance_trust_root_digest"));
                if fmt == "text" {
                    assert!(rendered.contains("authenticated=true"));
                    assert!(rendered.contains("governance_separation_enforced=false"));
                    assert!(rendered.contains(&format!("verification_mode={expected_mode}")));
                } else {
                    assert!(rendered.contains("\"authenticated\":true"));
                    assert!(rendered.contains(&format!("\"verified\":{rollback_checked}")));
                    assert!(rendered.contains("\"governance_separation_enforced\":false"));
                    assert!(
                        rendered.contains(&format!("\"verification_mode\":\"{expected_mode}\""))
                    );
                    assert!(rendered.contains(&format!("\"rollback_checked\":{rollback_checked}")));
                }
            }
        }

        // Bootstrap anchor with an explicitly bound governance trust root still emits
        // governance_separation_enforced=false and authenticated_bootstrap_* alongside
        // governance_trust_root_digest (proving root presence is never a proxy for separation).
        let boot_rooted_dir = dir.path().join("boot-rooted-anchor");
        let boot_rooted_hw_dir = dir.path().join("boot-rooted-hw");
        let boot_rooted_hw_store: std::sync::Arc<dyn munio_trust_anchor::TenantHighWaterStore> =
            std::sync::Arc::new(FileTenantHighWaterStore::create(&boot_rooted_hw_dir)?);
        let boot_rooted_pcfg = ApproverPrincipalConfig::new(
            pid("anchor:boot-rooted-1")?,
            [pid("mgmt:boot-rooted-1")?],
        )?
        .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, anchor_keys.clone())])?
        .with_bound_trusted_governance_keys(&gov_keys)?
        .with_bootstrap_allow_empty_governance_keys()
        .with_bound_governance_trust_root(bound_gov_root)
        .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
        .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;
        let boot_rooted_auth_cfg = AnchorAuthorityConfig::new(suite, make_boot_signing_keys())
            .with_high_water_store(boot_rooted_hw_store)
            .with_excluded_governance_keys(gov_keys)
            .with_bootstrap_empty_governance_keys()
            .with_tail_authenticator(
                munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                    vec![EpochTrustedKeys::new(1, anchor_keys.clone())],
                    std::sync::Arc::new(AlwaysAcceptVerifier),
                )
                .with_expected_trust_root(gov_root)
                .with_checkpoint_trust_binding(1, 1)
                .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
            );
        let mut boot_rooted_host = ApproverAnchorHost::open(
            &boot_rooted_dir,
            boot_rooted_pcfg,
            boot_rooted_auth_cfg,
            AlwaysAcceptSigner,
        )?;
        let _ = boot_rooted_host.authority_mut().append_checkpoint(
            munio_trust_anchor::AnchoredFloorRecord {
                tenant_id: tenant.clone(),
                trust_root_id: 1,
                role_id: 1,
                sequence: 1,
                floors: munio_kernel::trust::FloorVector {
                    trust_floor: 1,
                    revocation_epoch: 1,
                    profile_epoch: 0,
                    recovery_generation: 0,
                },
                key_set_epoch: 1,
                state_digest: Sha512Digest::from_bytes([0x89; 64]),
                prev_checkpoint_digest: munio_trust_anchor::GENESIS_PREV_DIGEST,
            },
        )?;
        drop(boot_rooted_host);

        let boot_rooted_tc_path = dir.path().join("boot-rooted-tc.json");
        write_restricted_file(&boot_rooted_tc_path, sample_trust_config_json().as_bytes())?;
        let boot_rooted_anchor_str = boot_rooted_dir.to_string_lossy().into_owned();
        let boot_rooted_hw_str = boot_rooted_hw_dir.to_string_lossy().into_owned();
        let boot_rooted_tc_str = boot_rooted_tc_path.to_string_lossy().into_owned();

        for fmt in ["text", "json"] {
            out.clear();
            err.clear();
            let ctx = AnchorVerificationContext::new_with_epoch_trusted_keys(
                &AlwaysAcceptVerifier,
                read_anchor_id_from_dir(&boot_rooted_dir)?,
                CryptoProfile::HybridDefenseInDepth,
                suite,
                &[EpochTrustedKeys::new(1, anchor_keys.clone())],
                sample_checkpoint_trust_policy(),
                sample_key_set_epoch_policy(),
                &gov_root,
            )?;
            let code = run_os_with_context(
                &[
                    OsString::from("anchor"),
                    OsString::from("verify-log"),
                    OsString::from("--anchor-dir"),
                    OsString::from(&boot_rooted_anchor_str),
                    OsString::from("--tenant"),
                    OsString::from(tenant.as_str()),
                    OsString::from("--trust-config"),
                    OsString::from(&boot_rooted_tc_str),
                    OsString::from("--high-water"),
                    OsString::from(&boot_rooted_hw_str),
                    OsString::from("-o"),
                    OsString::from(fmt),
                ],
                Some(ctx),
                &mut out,
                &mut err,
            );
            assert_eq!(
                code,
                MunioExitCode::Ok,
                "out={} err={}",
                String::from_utf8_lossy(&out),
                String::from_utf8_lossy(&err)
            );
            let rendered = String::from_utf8_lossy(&out);
            if fmt == "text" {
                assert!(rendered.contains("governance_separation_enforced=false"));
                assert!(
                    rendered.contains("verification_mode=authenticated_bootstrap_rollback_checked")
                );
                assert!(rendered.contains(&format!(
                    "pinned_governance_trust_root_digest={expected_digest}"
                )));
            } else {
                assert!(rendered.contains("\"verified\":true"));
                assert!(rendered.contains("\"governance_separation_enforced\":false"));
                assert!(rendered.contains(
                    "\"verification_mode\":\"authenticated_bootstrap_rollback_checked\""
                ));
                assert!(rendered.contains(&format!(
                    "\"pinned_governance_trust_root_digest\":\"{expected_digest}\""
                )));
            }
        }
    }

    Ok(())
}

#[test]
fn authenticated_verification_mode_tokens_are_distinct_and_non_overlapping() {
    let modes = [
        authenticated_verification_mode(true, true),
        authenticated_verification_mode(true, false),
        authenticated_verification_mode(false, true),
        authenticated_verification_mode(false, false),
    ];
    assert_eq!(modes[0], "authenticated_governed_rollback_checked");
    assert_eq!(modes[1], "authenticated_governed_without_rollback_check");
    assert_eq!(modes[2], "authenticated_bootstrap_rollback_checked");
    assert_eq!(modes[3], "authenticated_bootstrap_without_rollback_check");
    for (i, left) in modes.iter().enumerate() {
        for (j, right) in modes.iter().enumerate() {
            if i != j {
                assert!(
                    !left.contains(right),
                    "mode {left} must not contain distinct mode {right}"
                );
            }
        }
    }
}

#[test]
fn version_command_surfaces_compiled_security_features_in_text_and_json() {
    assert_eq!(format_compiled_features_text(&[]), "none");
    assert_eq!(
        format_compiled_features_text(&["bootstrap-empty-governance"]),
        "bootstrap-empty-governance"
    );
    assert_eq!(
        format_compiled_features_text(&["alpha", "beta"]),
        "alpha,beta"
    );

    let expected_features = munio_trust_anchor::COMPILED_RESTRICTED_FEATURES;
    #[cfg(feature = "bootstrap-empty-governance")]
    assert!(expected_features.contains(&"bootstrap-empty-governance"));
    #[cfg(not(feature = "bootstrap-empty-governance"))]
    assert!(!expected_features.contains(&"bootstrap-empty-governance"));

    let expected_text_suffix = format!(
        " features={}",
        format_compiled_features_text(expected_features)
    );
    let expected_json_features = format!(
        "\"compiled_features\":[{}]",
        expected_features
            .iter()
            .map(|f| format!("\"{f}\""))
            .collect::<Vec<_>>()
            .join(",")
    );

    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        run_os_with_context(&[OsString::from("version")], None, &mut out, &mut err),
        MunioExitCode::Ok
    );
    let text_out = String::from_utf8_lossy(&out);
    assert!(
        text_out.contains(&expected_text_suffix),
        "expected {expected_text_suffix} in {text_out}"
    );

    out.clear();
    err.clear();
    assert_eq!(
        run_os_with_context(
            &[
                OsString::from("version"),
                OsString::from("-o"),
                OsString::from("json")
            ],
            None,
            &mut out,
            &mut err
        ),
        MunioExitCode::Ok
    );
    let json_out = String::from_utf8_lossy(&out);
    assert!(
        json_out.contains(&expected_json_features),
        "expected {expected_json_features} in {json_out}"
    );
}

#[test]
fn wide_inline_flag_splitting_preserves_unpaired_utf16_surrogate_values() {
    let mut units: Vec<u16> = "--anchor-dir=C:\\anchor\\".encode_utf16().collect();
    units.push(0xD800);
    let mut expected_val_units: Vec<u16> = "C:\\anchor\\".encode_utf16().collect();
    expected_val_units.push(0xD800);
    assert_eq!(
        split_wide_flag_units(&units),
        Some((
            Some(String::from("--anchor-dir")),
            expected_val_units.as_slice()
        ))
    );

    let mut bad_flag_units: Vec<u16> = "--bad".encode_utf16().collect();
    bad_flag_units.push(0xD800);
    bad_flag_units.extend("=val".encode_utf16());
    let expected_bad_val: Vec<u16> = "val".encode_utf16().collect();
    assert_eq!(
        split_wide_flag_units(&bad_flag_units),
        Some((None, expected_bad_val.as_slice()))
    );

    let positional_eq: Vec<u16> = "key=value".encode_utf16().collect();
    assert_eq!(split_wide_flag_units(&positional_eq), None);

    let flag_no_eq: Vec<u16> = "--anchor-dir".encode_utf16().collect();
    assert_eq!(split_wide_flag_units(&flag_no_eq), None);

    assert_eq!(split_wide_flag_units(&[]), None);
}

#[cfg(windows)]
#[test]
fn windows_inline_flag_arg_preserves_unpaired_utf16_surrogate_path() {
    use std::os::windows::ffi::OsStringExt as _;

    let mut units: Vec<u16> = "--anchor-dir=C:\\anchor\\".encode_utf16().collect();
    units.push(0xD800);
    let raw_arg = OsString::from_wide(&units);

    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut expected_val_units: Vec<u16> = "C:\\anchor\\".encode_utf16().collect();
    expected_val_units.push(0xD800);
    let res = split_flag_arg(&raw_arg, OutputFormat::Text, &mut out, &mut err);
    assert_eq!(
        res,
        Ok((
            Cow::Owned(String::from("--anchor-dir")),
            Some(OsString::from_wide(&expected_val_units))
        ))
    );

    // Unpaired surrogate inside the flag name itself must still fail closed with UsageError.
    let mut bad_flag_units: Vec<u16> = "--bad".encode_utf16().collect();
    bad_flag_units.push(0xD800);
    bad_flag_units.extend("=value".encode_utf16());
    let bad_flag = OsString::from_wide(&bad_flag_units);
    let res = split_flag_arg(&bad_flag, OutputFormat::Text, &mut out, &mut err);
    assert_eq!(res, Err(MunioExitCode::UsageError));
}

#[test]
fn principal_error_mapping_validation_and_policy_parser_rejections() -> TestResult {
    // 1. Guard / dir-custody / trust-config error mappers.
    assert!(matches!(
        map_guard_error(TrustAnchorError::CorruptLog("corrupt")),
        ApproverError::CorruptPrincipalBinding("corrupt")
    ));
    assert!(matches!(
        map_guard_error(TrustAnchorError::HardLinkedEntry("link")),
        ApproverError::CorruptPrincipalBinding("link")
    ));
    assert!(matches!(
        map_guard_error(TrustAnchorError::Io(String::from("io"))),
        ApproverError::Io(_)
    ));
    assert!(matches!(
        map_guard_error(TrustAnchorError::InvalidInput("in")),
        ApproverError::TrustAnchor(TrustAnchorError::InvalidInput("in"))
    ));
    assert!(matches!(
        map_dir_custody_error(TrustAnchorError::Io(String::from("io"))),
        ApproverError::Io(_)
    ));
    assert!(matches!(
        map_dir_custody_error(TrustAnchorError::CorruptLog("dir")),
        ApproverError::TrustAnchor(TrustAnchorError::CorruptLog("dir"))
    ));
    assert!(matches!(
        map_trust_config_guard_error(TrustAnchorError::CorruptLog("cfg")),
        ApproverError::InvalidTrustConfig("cfg")
    ));
    assert!(matches!(
        map_trust_config_guard_error(TrustAnchorError::HardLinkedEntry("cfg-link")),
        ApproverError::InvalidTrustConfig("cfg-link")
    ));
    assert!(matches!(
        map_trust_config_guard_error(TrustAnchorError::Io(String::from("io"))),
        ApproverError::Io(_)
    ));
    assert!(matches!(
        map_trust_config_guard_error(TrustAnchorError::InvalidInput("in")),
        ApproverError::TrustAnchor(TrustAnchorError::InvalidInput("in"))
    ));

    // 2. validate_bound_anchor_key_set & validate_epoch_anchor_keys_against_checkpoint_policy.
    let key = BoundAnchorKey::from_trusted_key(&sample_single_bound_key())?;
    let empty_set: Vec<BoundAnchorKey> = Vec::new();
    assert!(matches!(
        validate_bound_anchor_key_set(empty_set),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));
    let mut dup_key = key.clone();
    dup_key.public_key_sha512 = "ee".repeat(64);
    assert!(matches!(
        validate_bound_anchor_key_set([key.clone(), dup_key]),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));

    let policy = sample_bound_checkpoint_policy();
    let empty_epochs = BTreeMap::new();
    assert!(matches!(
        validate_epoch_anchor_keys_against_checkpoint_policy(&empty_epochs, policy),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));
    let mut out_of_range = BTreeMap::new();
    out_of_range.insert(99, [key.clone()].into_iter().collect());
    assert!(matches!(
        validate_epoch_anchor_keys_against_checkpoint_policy(&out_of_range, policy),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));
    let mut empty_entry = BTreeMap::new();
    empty_entry.insert(1, std::collections::BTreeSet::new());
    assert!(matches!(
        validate_epoch_anchor_keys_against_checkpoint_policy(&empty_entry, policy),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));

    // 3. bound_epoch_anchor_keys_to_json & parse_bound_epoch_anchor_keys safe-int / ordering bounds.
    let mut safe_overflow = BTreeMap::new();
    safe_overflow.insert(
        BoundCheckpointPolicy::MAX_SAFE_U64 + 1,
        [key.clone()].into_iter().collect(),
    );
    assert!(matches!(
        bound_epoch_anchor_keys_to_json(&safe_overflow),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));
    let mut i64_overflow = BTreeMap::new();
    i64_overflow.insert(u64::MAX, [key].into_iter().collect());
    assert!(matches!(
        bound_epoch_anchor_keys_to_json(&i64_overflow),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));

    let valid_key_json =
        BoundAnchorKey::from_trusted_key(&sample_single_bound_key())?.to_json_value();
    let make_epoch_obj = |epoch: i64, keys: Option<JsonValue>| {
        let mut obj = BTreeMap::new();
        obj.insert(String::from("key_set_epoch"), JsonValue::Int(epoch));
        if let Some(k) = keys {
            obj.insert(String::from("trusted_keys"), k);
        }
        JsonValue::Object(obj)
    };
    assert!(
        parse_bound_epoch_anchor_keys(&[make_epoch_obj(
            MCJ1_MAX_SAFE_INT + 1,
            Some(JsonValue::Array(vec![valid_key_json.clone()])),
        )])
        .is_err()
    );
    assert!(
        parse_bound_epoch_anchor_keys(&[
            make_epoch_obj(2, Some(JsonValue::Array(vec![valid_key_json.clone()]))),
            make_epoch_obj(2, Some(JsonValue::Array(vec![valid_key_json.clone()]))),
        ])
        .is_err()
    );
    assert!(parse_bound_epoch_anchor_keys(&[make_epoch_obj(1, None)]).is_err());
    assert!(
        parse_bound_epoch_anchor_keys(&[make_epoch_obj(1, Some(JsonValue::Array(vec![])))])
            .is_err()
    );

    // 4. serialize_principal_policy missing-field guards.
    let base_cfg = ApproverPrincipalConfig::new(pid("anchor:ser-01")?, [pid("mgmt:01")?])?;
    assert!(matches!(
        serialize_principal_policy(&base_cfg),
        Err(ApproverError::UnboundAnchorKeys)
    ));
    let with_anchor_keys = base_cfg.with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(
        1,
        vec![sample_single_bound_key()],
    )])?;
    assert!(matches!(
        serialize_principal_policy(&with_anchor_keys),
        Err(ApproverError::UnboundGovernanceKeys)
    ));
    let with_gov_keys = with_anchor_keys
        .with_bound_trusted_governance_keys(&[sample_single_bound_governance_key()])?;
    assert!(matches!(
        serialize_principal_policy(&with_gov_keys),
        Err(ApproverError::UnboundGovernanceTrustRoot)
    ));
    let with_root =
        with_gov_keys.with_bound_governance_trust_root(sample_bound_governance_trust_root()?);
    assert!(matches!(
        serialize_principal_policy(&with_root),
        Err(ApproverError::UnboundCryptoPolicy)
    ));
    let with_crypto = with_root.with_bound_crypto_policy(
        CryptoProfile::HybridDefenseInDepth,
        SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
    );
    assert!(matches!(
        serialize_principal_policy(&with_crypto),
        Err(ApproverError::UnboundCheckpointPolicy)
    ));
    let full_cfg = with_crypto.with_bound_checkpoint_policy(policy)?;
    assert!(matches!(
        full_cfg
            .clone()
            .with_bound_profile_epoch(BoundCheckpointPolicy::MAX_SAFE_U64 + 1),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));

    // 5. parse_principal_policy field-by-field rejection paths.
    let valid_line = String::from_utf8(serialize_principal_policy(&full_cfg)?)?;
    let valid_obj = match parse_mcj1(valid_line.trim_end_matches('\n'))? {
        JsonValue::Object(m) => m,
        _ => return Err("expected object".into()),
    };
    let assert_bad_field = |key: &str, val: JsonValue| -> TestResult {
        let mut m = valid_obj.clone();
        m.insert(key.to_owned(), val);
        let s = format!("{}\n", JsonValue::Object(m).to_canonical_string()?);
        assert!(
            matches!(
                parse_principal_policy(&s),
                Err(ApproverError::CorruptPrincipalBinding(_))
            ),
            "expected CorruptPrincipalBinding for field {key}"
        );
        Ok(())
    };
    assert_bad_field("schema", JsonValue::String(String::from("wrong-schema")))?;
    assert_bad_field("governance_separation_enforced", JsonValue::Int(1))?;
    assert_bad_field("profile", JsonValue::Int(1))?;
    assert_bad_field("profile", JsonValue::String(String::from("bogus-profile")))?;
    assert_bad_field("profile_epoch", JsonValue::String(String::from("1")))?;
    let overflow_epoch_line = valid_line.replace(
        &format!("\"profile_epoch\":{}", full_cfg.bound_profile_epoch()),
        "\"profile_epoch\":9007199254740992",
    );
    assert!(matches!(
        parse_principal_policy(&overflow_epoch_line),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));
    assert_bad_field("observed_assurance_label", JsonValue::Int(1))?;
    assert_bad_field(
        "observed_assurance_label",
        JsonValue::String(String::from("bogus-label")),
    )?;
    assert_bad_field("suite", JsonValue::Int(1))?;
    assert_bad_field("suite", JsonValue::String(String::from("bogus-suite")))?;
    assert_bad_field("allow_empty_excluded_principals", JsonValue::Int(1))?;
    assert_bad_field("authority_principal", JsonValue::Int(1))?;
    assert_bad_field(
        "authority_principal",
        JsonValue::String(String::from("INVALID PRINCIPAL")),
    )?;
    assert_bad_field("bound_checkpoint_policy", JsonValue::Null)?;
    assert_bad_field("bound_epoch_anchor_keys", JsonValue::Null)?;
    assert_bad_field("bound_epoch_anchor_keys", JsonValue::Array(vec![]))?;
    assert_bad_field("bound_governance_keys", JsonValue::Null)?;
    assert_bad_field("bound_governance_trust_root", JsonValue::Null)?;
    assert_bad_field("excluded_principals", JsonValue::Null)?;

    // 6. parse_principal_policy structural / excluded_principals ordering & consistency checks.
    assert!(matches!(
        parse_principal_policy("{}\n"),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));
    let non_canonical = valid_line.replacen(":", ": ", 1);
    assert!(matches!(
        parse_principal_policy(&non_canonical),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));
    assert_bad_field(
        "excluded_principals",
        JsonValue::Array(vec![JsonValue::Int(1)]),
    )?;
    assert_bad_field(
        "excluded_principals",
        JsonValue::Array(vec![JsonValue::String(String::from("INVALID ID"))]),
    )?;
    assert_bad_field(
        "excluded_principals",
        JsonValue::Array(vec![
            JsonValue::String(String::from("mgmt:01")),
            JsonValue::String(String::from("mgmt:01")),
        ]),
    )?;
    assert_bad_field(
        "excluded_principals",
        JsonValue::Array(vec![
            JsonValue::String(String::from("mgmt:02")),
            JsonValue::String(String::from("mgmt:01")),
        ]),
    )?;
    assert_bad_field("excluded_principals", JsonValue::Array(vec![]))?;
    assert_bad_field("allow_empty_excluded_principals", JsonValue::Bool(true))?;

    // 7. BoundGovernanceTrustRoot JSON bounds & validation.
    let overflow_root = BoundGovernanceTrustRoot {
        keyset_digest: munio_contracts::digest::Sha512Digest::from_bytes([0xaa; 64]),
        root_epoch: BoundCheckpointPolicy::MAX_SAFE_U64 + 1,
    };
    assert!(overflow_root.to_json_value().is_err());
    let u64_root = BoundGovernanceTrustRoot {
        keyset_digest: munio_contracts::digest::Sha512Digest::from_bytes([0xaa; 64]),
        root_epoch: u64::MAX,
    };
    assert!(u64_root.to_json_value().is_err());
    for bad_root_json in [
        "123",
        "{}",
        r#"{"keyset_digest":123,"root_epoch":1}"#,
        r#"{"keyset_digest":"not-hex","root_epoch":1}"#,
    ] {
        let val = parse_mcj1(bad_root_json)?;
        assert!(BoundGovernanceTrustRoot::from_json_value(&val).is_err());
    }
    let neg_epoch_val = JsonValue::Object(BTreeMap::from([
        (
            String::from("keyset_digest"),
            JsonValue::String("aa".repeat(64)),
        ),
        (String::from("root_epoch"), JsonValue::Int(-1)),
    ]));
    assert!(BoundGovernanceTrustRoot::from_json_value(&neg_epoch_val).is_err());
    let huge_epoch_val = JsonValue::Object(BTreeMap::from([
        (
            String::from("keyset_digest"),
            JsonValue::String("aa".repeat(64)),
        ),
        (
            String::from("root_epoch"),
            JsonValue::Int(MCJ1_MAX_SAFE_INT + 1),
        ),
    ]));
    assert!(BoundGovernanceTrustRoot::from_json_value(&huge_epoch_val).is_err());

    // 8. parse_key_list error paths.
    assert!(parse_key_list(&[], true).is_err());
    for bad_entry_json in [
        r#"[1]"#,
        r#"[{}]"#,
        r#"[{"algorithm":1,"key_id":"k","public_key_hex":"aa"}]"#,
        r#"[{"algorithm":"ed25519","key_id":1,"public_key_hex":"aa"}]"#,
        r#"[{"algorithm":"ed25519","key_id":"k","public_key_hex":1}]"#,
        r#"[{"algorithm":"unknown","key_id":"k","public_key_hex":"aa"}]"#,
        r#"[{"algorithm":"ed25519","key_id":"k","public_key_hex":"aa"}]"#,
    ] {
        let JsonValue::Array(entries) = parse_mcj1(bad_entry_json)? else {
            return Err("expected array".into());
        };
        assert!(
            parse_key_list(&entries, true).is_err(),
            "expected error for {bad_entry_json}"
        );
    }
    let valid_ed_hex = "ab".repeat(32);
    let dup_json = format!(
        r#"[{{"algorithm":"ed25519","key_id":"k","public_key_hex":"{valid_ed_hex}"}},{{"algorithm":"ed25519","key_id":"k","public_key_hex":"{valid_ed_hex}"}}]"#
    );
    let JsonValue::Array(dup_entries) = parse_mcj1(&dup_json)? else {
        return Err("expected array".into());
    };
    assert!(parse_key_list(&dup_entries, true).is_err());

    // 9. AnchorVerificationContext checkpoint policy setter bounds.
    let anchor_id = AnchorId::from_bytes([0x55; 32])?;
    let gov_root_binding = sample_governance_trust_root_binding()?;
    let ctx = AnchorVerificationContext::new(
        &AlwaysAcceptVerifier,
        anchor_id,
        CryptoProfile::HybridDefenseInDepth,
        SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
        [(
            1,
            vec![BoundAnchorKey::from_trusted_key(&sample_single_bound_key())?],
        )],
        CheckpointTrustPolicy::Pinned(munio_trust_anchor::CheckpointTrustBinding {
            trust_root_id: 1,
            role_id: 1,
        }),
        KeySetEpochPolicy::Range {
            min_epoch: 1,
            max_epoch: 10,
        },
        &gov_root_binding,
    )?;
    assert!(
        ctx.clone()
            .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
            .is_err()
    );
    let updated = ctx.with_checkpoint_trust_policy(CheckpointTrustPolicy::Pinned(
        munio_trust_anchor::CheckpointTrustBinding {
            trust_root_id: 2,
            role_id: 3,
        },
    ))?;
    assert!(
        updated
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(5))
            .is_err()
    );

    // 10. parse_principal_policy missing required keys with unchanged object arity (13).
    for missing_key in ["bound_checkpoint_policy", "bound_governance_trust_root"] {
        let mut m = valid_obj.clone();
        let _ = m.remove(missing_key);
        m.insert(String::from("unexpected_filler"), JsonValue::Null);
        let s = format!("{}\n", JsonValue::Object(m).to_canonical_string()?);
        assert!(
            matches!(
                parse_principal_policy(&s),
                Err(ApproverError::CorruptPrincipalBinding(_))
            ),
            "expected CorruptPrincipalBinding when missing {missing_key}"
        );
    }

    Ok(())
}

#[cfg(unix)]
#[test]
fn prelock_principal_state_and_binding_mismatch_rejections() -> TestResult {
    let dir = TempDir::new("prelock-principal-neg")?;
    let base_cfg = ApproverPrincipalConfig::new(pid("anchor:prelock-01")?, [pid("mgmt:01")?])?
        .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(
            1,
            vec![sample_single_bound_key()],
        )])?
        .with_bound_trusted_governance_keys(&[sample_single_bound_governance_key()])?
        .with_bound_governance_trust_root(sample_bound_governance_trust_root()?)
        .with_bound_crypto_policy(
            CryptoProfile::HybridDefenseInDepth,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
        )
        .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;

    // 1. Pre-lock check refuses symlink at APPROVER_PRINCIPAL_FILE.
    let sym_dir = dir.path().join("sym-anchor");
    create_test_restricted_dir(&sym_dir)?;
    let target = dir.path().join("outside");
    write_restricted_file(&target, b"x")?;
    std::os::unix::fs::symlink(&target, sym_dir.join(APPROVER_PRINCIPAL_FILE))?;
    assert!(matches!(
        bind_anchor_principal(&sym_dir, &base_cfg),
        Err(ApproverError::CorruptPrincipalBinding(
            "symlink refused inside anchor directory"
        ))
    ));

    // 2. Pre-lock check refuses directory at APPROVER_PRINCIPAL_FILE.
    let dir_dir = dir.path().join("dir-anchor");
    create_test_restricted_dir(&dir_dir)?;
    create_test_restricted_dir(&dir_dir.join(APPROVER_PRINCIPAL_FILE))?;
    assert!(matches!(
        bind_anchor_principal(&dir_dir, &base_cfg),
        Err(ApproverError::CorruptPrincipalBinding(
            "expected regular file inside anchor store"
        ))
    ));

    // 3. Re-binding with a different checkpoint policy fails closed with mismatch.
    let mismatch_dir = dir.path().join("cp-mismatch");
    let _ = bind_anchor_principal(&mismatch_dir, &base_cfg)?;
    let other_cp = BoundCheckpointPolicy::new(2, 1, 1, 1)?;
    let mismatch_cfg = base_cfg.clone().with_bound_checkpoint_policy(other_cp)?;
    assert!(matches!(
        bind_anchor_principal(&mismatch_dir, &mismatch_cfg),
        Err(ApproverError::BoundCheckpointPolicyMismatch { .. })
    ));

    // 4. load_trust_config rejects invalid MCJ-1 JSON syntax.
    let bad_json = dir.path().join("bad-mcj1.json");
    write_restricted_file(&bad_json, b"{invalid}\n")?;
    assert!(matches!(
        load_trust_config(&bad_json),
        Err(ApproverError::InvalidTrustConfig(_))
    ));

    // 5. Missing principal binding file in an initialized directory fails closed.
    let no_principal = dir.path().join("no-principal");
    munio_trust_anchor::initialize_anchor_dir(&no_principal)?;
    assert!(matches!(
        read_bound_principal_policy(&no_principal),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));

    // 6. Unsafe ancestor permissions map to dedicated `unsafe_ancestor_permissions` reason.
    let err = ApproverError::TrustAnchor(TrustAnchorError::UnsafeAncestorPermissions(
        "ancestor directory must not be group/world writable without sticky bit",
    ));
    let mut out_buf = Vec::new();
    let code = emit_cli_error(
        OutputFormat::Json,
        &mut out_buf,
        &mut Vec::new(),
        MunioExitCode::ValidationError,
        map_approver_error_reason(&err),
        &err.to_string(),
    );
    assert_eq!(code, MunioExitCode::ValidationError);
    let json = String::from_utf8_lossy(&out_buf);
    assert!(json.contains("\"reason\":\"unsafe_ancestor_permissions\""));

    Ok(())
}

#[cfg(unix)]
#[test]
fn empty_flag_values_and_malformed_principals_return_usage_error() -> TestResult {
    let dir = TempDir::new("approver-empty-flags")?;
    let anchor_str = dir.path().join("anchor").to_string_lossy().into_owned();
    let tc_str = dir.path().join("trust.json").to_string_lossy().into_owned();
    let tenant = "01960a1b-2000-7000-8000-000000000001";

    let cases: Vec<Vec<&str>> = vec![
        // Empty inline (`--flag=`) and separated (`--flag ""`) values across all value-taking flags.
        vec!["anchor", "status", "--anchor-dir="],
        vec!["anchor", "status", "--anchor-dir", ""],
        vec![
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal=",
        ],
        vec![
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "",
        ],
        vec![
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "alice",
            "--exclude-principal=",
        ],
        vec![
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "alice",
            "--exclude-principal",
            "",
        ],
        vec![
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "alice",
            "--allow-no-excluded-principals",
            "--trust-config=",
        ],
        vec![
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "alice",
            "--allow-no-excluded-principals",
            "--trust-config",
            "",
        ],
        vec!["anchor", "status", "--anchor-dir", &anchor_str, "--tenant="],
        vec![
            "anchor",
            "status",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            "",
        ],
        vec![
            "anchor",
            "status",
            "--anchor-dir",
            &anchor_str,
            "--max-log-bytes=",
        ],
        vec![
            "anchor",
            "status",
            "--anchor-dir",
            &anchor_str,
            "--max-log-bytes",
            "",
        ],
        vec![
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
            "--trust-config",
            &tc_str,
            "--high-water=",
        ],
        vec![
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant,
            "--trust-config",
            &tc_str,
            "--high-water",
            "",
        ],
        vec!["version", "-o="],
        vec!["version", "-o", ""],
        vec!["version", "--output="],
        vec!["version", "--output", ""],
        // Malformed principal values map to CLI UsageError (exit 2).
        vec![
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "bad principal!",
            "--allow-no-excluded-principals",
            "--trust-config",
            &tc_str,
        ],
        vec![
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "alice",
            "--exclude-principal",
            "bad principal!",
            "--trust-config",
            &tc_str,
        ],
    ];
    for args in cases {
        let (code, _, stderr) = if args.contains(&"verify-log") {
            run_cli_with_default_verifier(&args)
        } else {
            run_cli(&args)
        };
        assert_eq!(
            code,
            MunioExitCode::UsageError,
            "expected UsageError for {args:?}, got {code:?}, stderr={stderr}"
        );
    }

    // Leading `-` flag values are rejected as missing values rather than passed to downstream parsers.
    for (args, expected_flag) in [
        (
            vec!["anchor", "status", "--anchor-dir", "-x"],
            "--anchor-dir",
        ),
        (
            vec![
                "anchor",
                "init",
                "--anchor-dir",
                anchor_str.as_str(),
                "--principal",
                "-next",
            ],
            "--principal",
        ),
        (
            vec![
                "anchor",
                "status",
                "--anchor-dir",
                anchor_str.as_str(),
                "--tenant",
                "-x",
            ],
            "--tenant",
        ),
        (
            vec![
                "anchor",
                "status",
                "--anchor-dir",
                anchor_str.as_str(),
                "--max-log-bytes",
                "-1",
            ],
            "--max-log-bytes",
        ),
        (vec!["version", "-o", "-x"], "--output"),
    ] {
        let (code, _, stderr) = run_cli(&args);
        assert_eq!(
            code,
            MunioExitCode::UsageError,
            "expected UsageError for {args:?}, got {code:?}, stderr={stderr}"
        );
        assert!(
            stderr.contains(&format!("missing value for {expected_flag}")),
            "expected missing-value diagnostic for {expected_flag}, got stderr={stderr}"
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn non_standalone_help_flags_reject_extra_arguments_with_usage_error() {
    for args in [
        vec!["version", "--help", "--bogus"],
        vec!["version", "--bogus", "-h"],
        vec!["anchor", "init", "--anchor-dir", "x", "--help", "--bogus"],
        vec!["anchor", "init", "--bogus", "--help"],
        vec!["anchor", "status", "--help", "--bogus"],
        vec!["anchor", "status", "--bogus", "-h"],
        vec!["anchor", "inspect-log", "--help", "--bogus"],
        vec!["anchor", "inspect-log", "--bogus", "-h"],
    ] {
        let (code, _, stderr) = run_cli(&args);
        assert_eq!(
            code,
            MunioExitCode::UsageError,
            "expected UsageError for {args:?}, got {code:?}, stderr={stderr}"
        );
    }
    for args in [
        vec!["anchor", "verify-log", "--help", "--bogus"],
        vec!["anchor", "verify-log", "--bogus", "-h"],
    ] {
        let (code, _, stderr) = run_cli_with_default_verifier(&args);
        assert_eq!(
            code,
            MunioExitCode::UsageError,
            "expected UsageError for {args:?}, got {code:?}, stderr={stderr}"
        );
    }
}

#[test]
fn usage_documents_usage_error_flags_and_rollback_unchecked_prefix() {
    for usage in [STANDALONE_USAGE, VERIFIER_USAGE] {
        for flag in [
            "--principal",
            "--exclude-principal",
            "--tenant",
            "--max-log-bytes",
        ] {
            assert!(usage.contains(flag), "usage missing {flag}: {usage}");
        }
    }
    assert!(VERIFIER_USAGE.contains("rollback_unchecked"));
}

#[cfg(unix)]
#[test]
fn prelock_principal_validation_tolerates_transient_staging_unlink_and_still_rejects_external_hard_link()
-> TestResult {
    let dir = TempDir::new("prelock-transient-unlink")?;
    let anchor_dir = dir.path().join("anchor");
    create_test_restricted_dir(&anchor_dir)?;
    let principal_path = anchor_dir.join(APPROVER_PRINCIPAL_FILE);
    let staging_path = anchor_dir.join(".approver-principal-tmp-1234-1");
    write_restricted_file(&principal_path, b"payload\n")?;
    fs::hard_link(&principal_path, &staging_path)?;

    let handle = TrustedDirHandle::open_existing_optional(&anchor_dir)?
        .ok_or("expected anchor dir to exist")?;

    // 1. Transient staging alias unlinked between initial stat (nlink == 2) and alias scan:
    //    re-stat observes nlink == 1 and succeeds.
    {
        let alias_to_remove = staging_path.clone();
        let _guard = principal_fault_injection::on_next_prelock_alias_scan(move || {
            let _ = fs::remove_file(&alias_to_remove);
        });
        validate_prelock_principal_state(&handle)?;
    }
    assert!(!staging_path.exists());

    // 2. Transient removal of both alias and principal file between initial stat and re-stat:
    //    re-stat observes None and succeeds.
    fs::hard_link(&principal_path, &staging_path)?;
    {
        let alias_to_remove = staging_path.clone();
        let principal_to_remove = principal_path.clone();
        let _guard = principal_fault_injection::on_next_prelock_alias_scan(move || {
            let _ = fs::remove_file(&alias_to_remove);
            let _ = fs::remove_file(&principal_to_remove);
        });
        validate_prelock_principal_state(&handle)?;
    }
    assert!(!principal_path.exists());

    // 3. Persistent external hard link (nlink == 2 with zero matching staging aliases) MUST still
    //    fail closed after re-stat.
    write_restricted_file(&principal_path, b"payload\n")?;
    let external_alias = anchor_dir.join("external-hardlink");
    fs::hard_link(&principal_path, &external_alias)?;
    assert_eq!(
        validate_prelock_principal_state(&handle),
        Err(ApproverError::CorruptPrincipalBinding(
            "hard-linked file refused inside anchor directory"
        ))
    );
    assert!(external_alias.exists());
    Ok(())
}

#[test]
fn parse_positive_sequence_enforces_canonical_positive_u64() {
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        crate::args::parse_positive_sequence(
            "1",
            "--trusted-floor-sequence",
            OutputFormat::Text,
            &mut out,
            &mut err,
        ),
        Ok(1)
    );
    assert_eq!(
        crate::args::parse_positive_sequence(
            "18446744073709551615",
            "--trusted-floor-sequence",
            OutputFormat::Text,
            &mut out,
            &mut err,
        ),
        Ok(u64::MAX)
    );
    for invalid in [
        "",
        "0",
        "00",
        "01",
        "+1",
        "-1",
        "1 ",
        " 1",
        "abc",
        "18446744073709551616",
    ] {
        out.clear();
        err.clear();
        assert!(
            crate::args::parse_positive_sequence(
                invalid,
                "--trusted-floor-sequence",
                OutputFormat::Text,
                &mut out,
                &mut err,
            )
            .is_err(),
            "expected error for sequence={invalid:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn anchor_reconcile_pending_highwater_cli_covers_trusted_floor_authorized_reset_and_fail_closed_validation()
-> TestResult {
    let dir = TempDir::new("cli-reconcile-pending-hwm")?;
    let anchor_dir = dir.path().join("anchor");
    let hw_dir = dir.path().join("hwm");
    let tc_path = dir.path().join("trust.json");
    write_restricted_file(&tc_path, sample_trust_config_json().as_bytes())?;

    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let anchor_keys = sample_full_suite_bound_keys();
    let gov_keys = sample_governance_trust_root_keys();
    let gov_root = sample_governance_trust_root_binding()?;
    let bound_gov_root = sample_bound_governance_trust_root()?;
    let tenant_floor = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789d1")?;
    let tenant_reset = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789d2")?;
    let hw_store: std::sync::Arc<dyn munio_trust_anchor::TenantHighWaterStore> =
        std::sync::Arc::new(FileTenantHighWaterStore::create(&hw_dir)?);
    let signing_keys: Vec<munio_custody::sign::SigningComponentKey> = suite
        .component_algorithms()
        .iter()
        .enumerate()
        .map(|(idx, &alg)| munio_custody::sign::SigningComponentKey {
            algorithm: String::from(alg),
            key_id: format!("anc-{idx}"),
            secret_key: munio_custody::secret::SecretVec::new(vec![0x22u8; 32]),
        })
        .collect();
    let pcfg =
        ApproverPrincipalConfig::new(pid("anchor:recon-cli-1")?, [pid("mgmt:recon-cli-1")?])?
            .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, anchor_keys.clone())])?
            .with_bound_trusted_governance_keys(&gov_keys)?
            .with_bound_governance_trust_root(bound_gov_root)
            .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
            .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;
    let auth_cfg = AnchorAuthorityConfig::new(suite, signing_keys)
        .with_high_water_store(hw_store)
        .with_excluded_governance_keys(gov_keys)
        .with_tail_authenticator(
            munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, anchor_keys.clone())],
                std::sync::Arc::new(AlwaysAcceptVerifier),
            )
            .with_expected_trust_root(gov_root)
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
        );
    let mut host = ApproverAnchorHost::open(&anchor_dir, pcfg, auth_cfg, AlwaysAcceptSigner)?;
    let rec1 = munio_trust_anchor::AnchoredFloorRecord {
        tenant_id: tenant_floor.clone(),
        trust_root_id: 1,
        role_id: 1,
        sequence: 1,
        floors: munio_kernel::trust::FloorVector {
            trust_floor: 1,
            revocation_epoch: 1,
            profile_epoch: 0,
            recovery_generation: 0,
        },
        key_set_epoch: 1,
        state_digest: Sha512Digest::from_bytes([0x61; 64]),
        prev_checkpoint_digest: munio_trust_anchor::GENESIS_PREV_DIGEST,
    };
    let d1 = rec1.checkpoint_digest()?;
    let _ = host.authority_mut().append_checkpoint(rec1)?;
    drop(host);

    // Simulate pending-without-record for both tenant_floor (has log) and tenant_reset (no log).
    write_restricted_file(&hw_dir.join(".munio-highwater-manifest"), b"")?;
    let tenant_record_path = hw_dir
        .join("tenants")
        .join(format!("{}.highwater", tenant_floor.as_str()));
    assert!(
        tenant_record_path.exists(),
        "expected committed tenant high-water record before simulating wedged pending state"
    );
    fs::remove_file(&tenant_record_path)?;
    write_restricted_file(
        &hw_dir.join(".munio-highwater-pending"),
        format!("{}\n{}\n", tenant_floor.as_str(), tenant_reset.as_str()).as_bytes(),
    )?;

    let anchor_str = anchor_dir.to_string_lossy().into_owned();
    let hw_str = hw_dir.to_string_lossy().into_owned();
    let tc_str = tc_path.to_string_lossy().into_owned();
    let d1_hex = d1.to_hex();

    // 1. Standalone CLI refuses reconcile-pending-highwater (verifier mode only).
    let (code, _, stderr) = run_cli(&["anchor", "reconcile-pending-highwater"]);
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(stderr.contains("unknown anchor subcommand"));

    // 2. Help flag works standalone and fails with extra flags.
    let (code, stdout, _) =
        run_cli_with_default_verifier(&["anchor", "reconcile-pending-highwater", "--help"]);
    assert_eq!(code, MunioExitCode::Ok);
    assert!(stdout.contains("reconcile-pending-highwater"));
    let (code, _, _) = run_cli_with_default_verifier(&[
        "anchor",
        "reconcile-pending-highwater",
        "--help",
        "--bogus",
    ]);
    assert_eq!(code, MunioExitCode::UsageError);

    // 3. Flag validation errors (missing evidence, mutual exclusion, invalid sequence/digest/ref,
    //    missing paired flag, non-existent --high-water dir never created).
    let nonexistent_hw = dir.path().join("does-not-exist-hw");
    let nonexistent_hw_str = nonexistent_hw.to_string_lossy().into_owned();
    for bad_args in [
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            anchor_str.as_str(),
            "--tenant",
            tenant_floor.as_str(),
            "--trust-config",
            tc_str.as_str(),
            "--high-water",
            hw_str.as_str(),
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            anchor_str.as_str(),
            "--tenant",
            tenant_floor.as_str(),
            "--trust-config",
            tc_str.as_str(),
            "--high-water",
            hw_str.as_str(),
            "--trusted-sequence",
            "1",
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            anchor_str.as_str(),
            "--tenant",
            tenant_floor.as_str(),
            "--trust-config",
            tc_str.as_str(),
            "--high-water",
            hw_str.as_str(),
            "--trusted-digest",
            d1_hex.as_str(),
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            anchor_str.as_str(),
            "--tenant",
            tenant_floor.as_str(),
            "--trust-config",
            tc_str.as_str(),
            "--high-water",
            hw_str.as_str(),
            "--trusted-sequence",
            "0",
            "--trusted-digest",
            d1_hex.as_str(),
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            anchor_str.as_str(),
            "--tenant",
            tenant_floor.as_str(),
            "--trust-config",
            tc_str.as_str(),
            "--high-water",
            hw_str.as_str(),
            "--trusted-sequence",
            "1",
            "--trusted-digest",
            "not-hex",
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            anchor_str.as_str(),
            "--tenant",
            tenant_floor.as_str(),
            "--trust-config",
            tc_str.as_str(),
            "--high-water",
            hw_str.as_str(),
            "--trusted-sequence",
            "1",
            "--trusted-digest",
            d1_hex.as_str(),
            "--abandon-uncommitted-manual-reset",
            "--authorization-ref",
            "INC-1",
            "--operator-principal",
            "ops:alice",
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            anchor_str.as_str(),
            "--tenant",
            tenant_floor.as_str(),
            "--trust-config",
            tc_str.as_str(),
            "--high-water",
            hw_str.as_str(),
            "--trusted-sequence",
            "1",
            "--trusted-digest",
            d1_hex.as_str(),
            "--operator-principal",
            "ops:alice",
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            anchor_str.as_str(),
            "--tenant",
            tenant_reset.as_str(),
            "--trust-config",
            tc_str.as_str(),
            "--high-water",
            hw_str.as_str(),
            "--abandon-uncommitted-manual-reset",
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            anchor_str.as_str(),
            "--tenant",
            tenant_reset.as_str(),
            "--trust-config",
            tc_str.as_str(),
            "--high-water",
            hw_str.as_str(),
            "--abandon-uncommitted-manual-reset",
            "--authorization-ref",
            "INC-1",
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            anchor_str.as_str(),
            "--tenant",
            tenant_reset.as_str(),
            "--trust-config",
            tc_str.as_str(),
            "--high-water",
            hw_str.as_str(),
            "--abandon-uncommitted-manual-reset",
            "--operator-principal",
            "ops:alice",
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            anchor_str.as_str(),
            "--tenant",
            tenant_reset.as_str(),
            "--trust-config",
            tc_str.as_str(),
            "--high-water",
            hw_str.as_str(),
            "--authorization-ref",
            "INC-1",
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            anchor_str.as_str(),
            "--tenant",
            tenant_reset.as_str(),
            "--trust-config",
            tc_str.as_str(),
            "--high-water",
            hw_str.as_str(),
            "--operator-principal",
            "ops:alice",
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            anchor_str.as_str(),
            "--tenant",
            tenant_reset.as_str(),
            "--trust-config",
            tc_str.as_str(),
            "--high-water",
            hw_str.as_str(),
            "--abandon-uncommitted-manual-reset",
            "--authorization-ref",
            "bad space",
            "--operator-principal",
            "ops:alice",
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            anchor_str.as_str(),
            "--tenant",
            tenant_reset.as_str(),
            "--trust-config",
            tc_str.as_str(),
            "--high-water",
            hw_str.as_str(),
            "--abandon-uncommitted-manual-reset",
            "--authorization-ref",
            "INC-1",
            "--operator-principal",
            "bad space",
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            anchor_str.as_str(),
            "--tenant",
            tenant_reset.as_str(),
            "--trust-config",
            tc_str.as_str(),
            "--high-water",
            hw_str.as_str(),
            "--abandon-uncommitted-manual-reset",
            "--authorization-ref",
            "INC-1",
            "--operator-principal",
            "",
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            anchor_str.as_str(),
            "--tenant",
            tenant_floor.as_str(),
            "--trust-config",
            tc_str.as_str(),
            "--high-water",
            hw_str.as_str(),
            "--max-log-bytes",
            "0",
            "--trusted-sequence",
            "1",
            "--trusted-digest",
            d1_hex.as_str(),
        ],
        vec!["anchor", "reconcile-pending-highwater", "--unknown-flag"],
    ] {
        let (code, _, _) = run_cli_with_default_verifier(&bad_args);
        assert_eq!(
            code,
            MunioExitCode::UsageError,
            "expected UsageError for {bad_args:?}"
        );
    }

    let (code, _, _) = run_cli_with_default_verifier(&[
        "anchor",
        "reconcile-pending-highwater",
        "--anchor-dir",
        anchor_str.as_str(),
        "--tenant",
        tenant_floor.as_str(),
        "--trust-config",
        tc_str.as_str(),
        "--high-water",
        nonexistent_hw_str.as_str(),
        "--trusted-sequence",
        "1",
        "--trusted-digest",
        d1_hex.as_str(),
    ]);
    assert_ne!(code, MunioExitCode::Ok);
    assert!(
        !nonexistent_hw.exists(),
        "reconcile-pending-highwater must never create a nonexistent high-water store"
    );

    // 4. TrustedFloor reconciliation succeeds in JSON mode and unlocks subsequent verify-log
    //    with --high-water!
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_os_with_default_verifier(
        &[
            OsString::from("anchor"),
            OsString::from("reconcile-pending-highwater"),
            OsString::from("--anchor-dir"),
            OsString::from(&anchor_str),
            OsString::from("--tenant"),
            OsString::from(tenant_floor.as_str()),
            OsString::from("--trust-config"),
            OsString::from(&tc_str),
            OsString::from("--high-water"),
            OsString::from(&hw_str),
            OsString::from("--trusted-sequence"),
            OsString::from("1"),
            OsString::from("--trusted-digest"),
            OsString::from(&d1_hex),
            OsString::from("-o"),
            OsString::from("json"),
        ],
        &AlwaysAcceptVerifier,
        &mut out,
        &mut err,
    );
    assert_eq!(
        code,
        MunioExitCode::Ok,
        "out={} err={}",
        String::from_utf8_lossy(&out),
        String::from_utf8_lossy(&err)
    );
    let recon_json = String::from_utf8_lossy(&out);
    assert!(recon_json.contains("\"reconciled\":true"));
    assert!(recon_json.contains("\"action\":\"completed_from_authenticated_log\""));
    assert!(recon_json.contains("\"high_water_sequence\":1"));
    assert!(recon_json.contains(&format!("\"checkpoint_digest\":\"{d1_hex}\"")));

    // Subsequent verify-log --high-water -o json reports verified=true and rollback_checked=true!
    out.clear();
    err.clear();
    let code = run_os_with_default_verifier(
        &[
            OsString::from("anchor"),
            OsString::from("verify-log"),
            OsString::from("--anchor-dir"),
            OsString::from(&anchor_str),
            OsString::from("--tenant"),
            OsString::from(tenant_floor.as_str()),
            OsString::from("--trust-config"),
            OsString::from(&tc_str),
            OsString::from("--high-water"),
            OsString::from(&hw_str),
            OsString::from("-o"),
            OsString::from("json"),
        ],
        &AlwaysAcceptVerifier,
        &mut out,
        &mut err,
    );
    assert_eq!(code, MunioExitCode::Ok);
    let verify_json = String::from_utf8_lossy(&out);
    assert!(verify_json.contains("\"verified\":true"));
    assert!(verify_json.contains("\"rollback_checked\":true"));

    // 5a. AuditedManualTrustReset without an externally configured reset-audit sink fails closed
    //     with PolicyRefused (`invalid_verification_context`) before mutating disk!
    let (code, _, stderr_no_sink) = run_cli_with_default_verifier(&[
        "anchor",
        "reconcile-pending-highwater",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        tenant_reset.as_str(),
        "--trust-config",
        &tc_str,
        "--high-water",
        &hw_str,
        "--abandon-uncommitted-manual-reset",
        "--authorization-ref",
        "INC-2026-9999",
        "--operator-principal",
        "ops:alice-oncall",
    ]);
    assert_eq!(code, MunioExitCode::PolicyRefused);
    assert!(
        stderr_no_sink
            .contains("manual trust reset requires an independently protected reset_audit_sink"),
        "stderr={stderr_no_sink}"
    );
    assert!(
        fs::read_to_string(hw_dir.join(".munio-highwater-pending"))?
            .contains(tenant_reset.as_str()),
        "missing sink must not mutate pending marker"
    );

    // 5b. AuditedManualTrustReset succeeds in text mode with an external reset-audit sink and
    //     writes a durable hash-chained canonical audit record in `.munio-highwater-reset-audit`.
    let reset_audit_sink: std::sync::Arc<dyn HighWaterResetAuditSink> =
        std::sync::Arc::new(TestResetAuditSink::new());
    out.clear();
    err.clear();
    let code = run_os_with_default_verifier_and_sink(
        &[
            OsString::from("anchor"),
            OsString::from("reconcile-pending-highwater"),
            OsString::from("--anchor-dir"),
            OsString::from(&anchor_str),
            OsString::from("--tenant"),
            OsString::from(tenant_reset.as_str()),
            OsString::from("--trust-config"),
            OsString::from(&tc_str),
            OsString::from("--high-water"),
            OsString::from(&hw_str),
            OsString::from("--abandon-uncommitted-manual-reset"),
            OsString::from("--authorization-ref"),
            OsString::from("INC-2026-9999"),
            OsString::from("--operator-principal"),
            OsString::from("ops:alice-oncall"),
        ],
        &AlwaysAcceptVerifier,
        std::sync::Arc::clone(&reset_audit_sink),
        &mut out,
        &mut err,
    );
    assert_eq!(
        code,
        MunioExitCode::Ok,
        "out={} err={}",
        String::from_utf8_lossy(&out),
        String::from_utf8_lossy(&err)
    );
    let reset_text = String::from_utf8_lossy(&out);
    assert!(reset_text.starts_with("reconciled principal="));
    assert!(reset_text.contains("action=abandoned_by_audited_manual_reset"));
    assert!(reset_text.contains("authorization_ref=INC-2026-9999"));
    assert!(reset_text.contains("reset_audit_recorded_at_unix_secs="));
    assert!(reset_text.contains("reset_audit_sequence=1"));
    assert!(reset_text.contains("reset_audit_record_sha512="));
    let audit_log_after_text =
        fs::read_to_string(hw_dir.join(munio_trust_anchor::HIGH_WATER_RESET_AUDIT_FILE))?;
    assert!(audit_log_after_text.contains("\"authorization_ref\":\"INC-2026-9999\""));
    assert!(audit_log_after_text.contains("\"authority_principal\":\"anchor:recon-cli-1\""));
    assert!(audit_log_after_text.contains("\"operator_principal\":\"ops:alice-oncall\""));
    assert!(audit_log_after_text.contains(&format!(
        "\"prev_record_sha512\":\"{}\"",
        GENESIS_PREV_DIGEST.to_hex()
    )));
    assert!(audit_log_after_text.contains("\"sequence\":1"));
    assert!(audit_log_after_text.contains("\"schema\":\"munio-highwater-reset-audit-v1\""));

    // Subsequent verify-log --high-water with the bound sink succeeds while audit history is intact.
    let (code, v_out, v_err) = run_cli_with_default_verifier_and_sink(
        &[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant_floor.as_str(),
            "--trust-config",
            &tc_str,
            "--high-water",
            &hw_str,
            "-o",
            "json",
        ],
        std::sync::Arc::clone(&reset_audit_sink),
    );
    assert_eq!(code, MunioExitCode::Ok, "out={v_out} err={v_err}");
    assert!(v_out.contains("\"verified\":true"));
    assert!(v_out.contains("\"rollback_checked\":true"));

    // 6. Exercise TrustedFloor text output, AuditedManualTrustReset JSON output, inline/duplicate
    //    flags, missing required flags, invalid tenant, missing anchor dir, symlinked anchor dir,
    //    corrupt principal/trust-config, and runtime reconciliation failure.
    let tenant_text_floor = TenantId::parse("0196f1f1-2222-7000-8000-000000000103")?;
    let tenant_json_reset = TenantId::parse("0196f1f1-2222-7000-8000-000000000104")?;
    let signing_keys2: Vec<munio_custody::sign::SigningComponentKey> = suite
        .component_algorithms()
        .iter()
        .enumerate()
        .map(|(idx, &alg)| munio_custody::sign::SigningComponentKey {
            algorithm: String::from(alg),
            key_id: format!("anc-{idx}"),
            secret_key: munio_custody::secret::SecretVec::new(vec![0x22u8; 32]),
        })
        .collect();
    let pcfg2 =
        ApproverPrincipalConfig::new(pid("anchor:recon-cli-1")?, [pid("mgmt:recon-cli-1")?])?
            .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, anchor_keys.clone())])?
            .with_bound_trusted_governance_keys(&sample_governance_trust_root_keys())?
            .with_bound_governance_trust_root(sample_bound_governance_trust_root()?)
            .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
            .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;
    let auth_cfg2 = AnchorAuthorityConfig::new(suite, signing_keys2)
        .with_high_water_store(std::sync::Arc::new(
            FileTenantHighWaterStore::open_existing(&hw_dir)?,
        ))
        .with_excluded_governance_keys(sample_governance_trust_root_keys())
        .with_tail_authenticator(
            munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, anchor_keys)],
                std::sync::Arc::new(AlwaysAcceptVerifier),
            )
            .with_expected_trust_root(sample_governance_trust_root_binding()?)
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
        );
    let mut host2 = ApproverAnchorHost::open(&anchor_dir, pcfg2, auth_cfg2, AlwaysAcceptSigner)?;
    let rec2 = munio_trust_anchor::AnchoredFloorRecord {
        tenant_id: tenant_text_floor.clone(),
        trust_root_id: 1,
        role_id: 1,
        sequence: 1,
        floors: munio_kernel::trust::FloorVector {
            trust_floor: 1,
            revocation_epoch: 1,
            profile_epoch: 0,
            recovery_generation: 0,
        },
        key_set_epoch: 1,
        state_digest: Sha512Digest::from_bytes([0x62; 64]),
        prev_checkpoint_digest: munio_trust_anchor::GENESIS_PREV_DIGEST,
    };
    let d2 = rec2.checkpoint_digest()?;
    let d2_hex = d2.to_hex();
    let _ = host2.authority_mut().append_checkpoint(rec2)?;
    drop(host2);

    // Put tenant_text_floor and tenant_json_reset into wedged pending state while keeping
    // tenant_floor committed in manifest.
    write_restricted_file(
        &hw_dir.join(".munio-highwater-manifest"),
        format!("{}\n", tenant_floor.as_str()).as_bytes(),
    )?;
    fs::remove_file(
        hw_dir
            .join("tenants")
            .join(format!("{}.highwater", tenant_text_floor.as_str())),
    )?;
    write_restricted_file(
        &hw_dir.join(".munio-highwater-pending"),
        format!(
            "{}\n{}\n",
            tenant_text_floor.as_str(),
            tenant_json_reset.as_str()
        )
        .as_bytes(),
    )?;

    // Duplicate flags, missing required flags, inline boolean error, invalid output, invalid tenant.
    for extra_bad in [
        vec!["anchor", "reconcile-pending-highwater", "--help=1"],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            anchor_str.as_str(),
            "--anchor-dir",
            anchor_str.as_str(),
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--tenant",
            tenant_text_floor.as_str(),
            "--tenant",
            tenant_text_floor.as_str(),
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--high-water",
            hw_str.as_str(),
            "--high-water",
            hw_str.as_str(),
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--trust-config",
            tc_str.as_str(),
            "--trust-config",
            tc_str.as_str(),
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--trusted-sequence",
            "1",
            "--trusted-sequence",
            "1",
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--trusted-digest",
            d2_hex.as_str(),
            "--trusted-digest",
            d2_hex.as_str(),
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--abandon-uncommitted-manual-reset=true",
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--abandon-uncommitted-manual-reset",
            "--abandon-uncommitted-manual-reset",
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--authorization-ref",
            "INC-1",
            "--authorization-ref",
            "INC-2",
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--operator-principal",
            "ops:alice",
            "--operator-principal",
            "ops:bob",
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--max-log-bytes",
            "1024",
            "--max-log-bytes",
            "1024",
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "-o",
            "json",
            "--output",
            "text",
        ],
        vec!["anchor", "reconcile-pending-highwater", "-o", "yaml"],
        // Missing each required flag in turn
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--tenant",
            tenant_text_floor.as_str(),
            "--high-water",
            hw_str.as_str(),
            "--trust-config",
            tc_str.as_str(),
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            anchor_str.as_str(),
            "--high-water",
            hw_str.as_str(),
            "--trust-config",
            tc_str.as_str(),
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            anchor_str.as_str(),
            "--tenant",
            tenant_text_floor.as_str(),
            "--trust-config",
            tc_str.as_str(),
        ],
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            anchor_str.as_str(),
            "--tenant",
            tenant_text_floor.as_str(),
            "--high-water",
            hw_str.as_str(),
        ],
        // Invalid tenant syntax
        vec![
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            anchor_str.as_str(),
            "--tenant",
            "not-a-uuid",
            "--high-water",
            hw_str.as_str(),
            "--trust-config",
            tc_str.as_str(),
            "--trusted-sequence",
            "1",
            "--trusted-digest",
            d2_hex.as_str(),
        ],
    ] {
        let (code, _, _) = run_cli_with_default_verifier(&extra_bad);
        assert_eq!(
            code,
            MunioExitCode::UsageError,
            "expected UsageError for {extra_bad:?}"
        );
    }

    // Missing anchor dir -> AnchorNotFound via lock_anchor_dir_exclusive_for_approver.
    let missing_anchor = dir.path().join("no-such-anchor-dir");
    let missing_anchor_str = missing_anchor.to_string_lossy().into_owned();
    let (code, _, _) = run_cli_with_default_verifier(&[
        "anchor",
        "reconcile-pending-highwater",
        "--anchor-dir",
        &missing_anchor_str,
        "--tenant",
        tenant_text_floor.as_str(),
        "--trust-config",
        &tc_str,
        "--high-water",
        &hw_str,
        "--trusted-sequence",
        "1",
        "--trusted-digest",
        &d2_hex,
    ]);
    assert_eq!(code, MunioExitCode::NotFound);

    // Symlinked anchor dir -> custody error path in lock_anchor_dir_exclusive_for_approver.
    let symlink_anchor = dir.path().join("symlink-anchor-dir");
    std::os::unix::fs::symlink(&anchor_dir, &symlink_anchor)?;
    let symlink_anchor_str = symlink_anchor.to_string_lossy().into_owned();
    let (code, _, _) = run_cli_with_default_verifier(&[
        "anchor",
        "reconcile-pending-highwater",
        "--anchor-dir",
        &symlink_anchor_str,
        "--tenant",
        tenant_text_floor.as_str(),
        "--trust-config",
        &tc_str,
        "--high-water",
        &hw_str,
        "--trusted-sequence",
        "1",
        "--trusted-digest",
        &d2_hex,
    ]);
    assert_eq!(code, MunioExitCode::ValidationError);

    // Runtime reconciliation failure (mismatched trusted digest) surfaces Conflict.
    let wrong_digest_hex = Sha512Digest::from_bytes([0xee; 64]).to_hex();
    out.clear();
    err.clear();
    let code = run_os_with_default_verifier(
        &[
            OsString::from("anchor"),
            OsString::from("reconcile-pending-highwater"),
            OsString::from("--anchor-dir"),
            OsString::from(&anchor_str),
            OsString::from("--tenant"),
            OsString::from(tenant_text_floor.as_str()),
            OsString::from("--trust-config"),
            OsString::from(&tc_str),
            OsString::from("--high-water"),
            OsString::from(&hw_str),
            OsString::from("--trusted-sequence"),
            OsString::from("1"),
            OsString::from("--trusted-digest"),
            OsString::from(&wrong_digest_hex),
        ],
        &AlwaysAcceptVerifier,
        &mut out,
        &mut err,
    );
    assert_eq!(code, MunioExitCode::Conflict);

    // TrustedFloor text output with explicit --max-log-bytes.
    out.clear();
    err.clear();
    let code = run_os_with_default_verifier(
        &[
            OsString::from("anchor"),
            OsString::from("reconcile-pending-highwater"),
            OsString::from("--anchor-dir"),
            OsString::from(&anchor_str),
            OsString::from("--tenant"),
            OsString::from(tenant_text_floor.as_str()),
            OsString::from("--trust-config"),
            OsString::from(&tc_str),
            OsString::from("--high-water"),
            OsString::from(&hw_str),
            OsString::from("--max-log-bytes"),
            OsString::from("65536"),
            OsString::from("--trusted-sequence"),
            OsString::from("1"),
            OsString::from("--trusted-digest"),
            OsString::from(&d2_hex),
        ],
        &AlwaysAcceptVerifier,
        &mut out,
        &mut err,
    );
    assert_eq!(
        code,
        MunioExitCode::Ok,
        "out={} err={}",
        String::from_utf8_lossy(&out),
        String::from_utf8_lossy(&err)
    );
    let floor_text = String::from_utf8_lossy(&out);
    assert!(floor_text.contains("action=completed_from_authenticated_log"));
    assert!(floor_text.contains("high_water_sequence=1"));
    assert!(floor_text.contains(&format!("checkpoint_digest={d2_hex}")));

    // AuditedManualTrustReset JSON output with the bound external reset-audit sink.
    out.clear();
    err.clear();
    let code = run_os_with_default_verifier_and_sink(
        &[
            OsString::from("anchor"),
            OsString::from("reconcile-pending-highwater"),
            OsString::from("--anchor-dir"),
            OsString::from(&anchor_str),
            OsString::from("--tenant"),
            OsString::from(tenant_json_reset.as_str()),
            OsString::from("--trust-config"),
            OsString::from(&tc_str),
            OsString::from("--high-water"),
            OsString::from(&hw_str),
            OsString::from("--abandon-uncommitted-manual-reset"),
            OsString::from("--authorization-ref"),
            OsString::from("INC-2026-JSON"),
            OsString::from("--operator-principal"),
            OsString::from("ops:bob-oncall"),
            OsString::from("-o"),
            OsString::from("json"),
        ],
        &AlwaysAcceptVerifier,
        std::sync::Arc::clone(&reset_audit_sink),
        &mut out,
        &mut err,
    );
    assert_eq!(
        code,
        MunioExitCode::Ok,
        "out={} err={}",
        String::from_utf8_lossy(&out),
        String::from_utf8_lossy(&err)
    );
    let reset_json = String::from_utf8_lossy(&out);
    assert!(reset_json.contains("\"reconciled\":true"));
    assert!(reset_json.contains("\"action\":\"abandoned_by_audited_manual_reset\""));
    assert!(reset_json.contains("\"authorization_ref\":\"INC-2026-JSON\""));
    assert!(reset_json.contains("\"reset_audit_recorded_at_unix_secs\":"));
    assert!(reset_json.contains("\"reset_audit_sequence\":2"));
    assert!(reset_json.contains("\"reset_audit_record_sha512\":\""));
    let audit_log_after_json =
        fs::read_to_string(hw_dir.join(munio_trust_anchor::HIGH_WATER_RESET_AUDIT_FILE))?;
    assert_eq!(audit_log_after_json.lines().count(), 2);
    assert!(audit_log_after_json.contains("\"authorization_ref\":\"INC-2026-JSON\""));
    assert!(audit_log_after_json.contains("\"authority_principal\":\"anchor:recon-cli-1\""));
    assert!(audit_log_after_json.contains("\"operator_principal\":\"ops:bob-oncall\""));
    assert!(audit_log_after_json.contains("\"sequence\":2"));

    // Assert exact error messages for partial evidence flag pairs and authorization_ref exact
    // length boundaries (128 accepted, 129 and 130 rejected).
    let (code, _, stderr_seq_only) = run_cli_with_default_verifier(&[
        "anchor",
        "reconcile-pending-highwater",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        tenant_floor.as_str(),
        "--trust-config",
        &tc_str,
        "--high-water",
        &hw_str,
        "--trusted-sequence",
        "1",
    ]);
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(stderr_seq_only.contains("both --trusted-sequence and --trusted-digest are required"));

    let (code, _, stderr_abandon_only) = run_cli_with_default_verifier(&[
        "anchor",
        "reconcile-pending-highwater",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        tenant_floor.as_str(),
        "--trust-config",
        &tc_str,
        "--high-water",
        &hw_str,
        "--abandon-uncommitted-manual-reset",
    ]);
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(
        stderr_abandon_only
            .contains("--abandon-uncommitted-manual-reset requires --authorization-ref")
    );

    let (code, _, stderr_abandon_no_op) = run_cli_with_default_verifier(&[
        "anchor",
        "reconcile-pending-highwater",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        tenant_floor.as_str(),
        "--trust-config",
        &tc_str,
        "--high-water",
        &hw_str,
        "--abandon-uncommitted-manual-reset",
        "--authorization-ref",
        "INC-1",
    ]);
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(
        stderr_abandon_no_op
            .contains("--abandon-uncommitted-manual-reset requires --operator-principal")
    );

    let (code, _, stderr_ref_only) = run_cli_with_default_verifier(&[
        "anchor",
        "reconcile-pending-highwater",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        tenant_floor.as_str(),
        "--trust-config",
        &tc_str,
        "--high-water",
        &hw_str,
        "--authorization-ref",
        "INC-1",
    ]);
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(stderr_ref_only.contains(
        "--authorization-ref and --operator-principal require --abandon-uncommitted-manual-reset"
    ));

    let (code, _, stderr_op_only) = run_cli_with_default_verifier(&[
        "anchor",
        "reconcile-pending-highwater",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        tenant_floor.as_str(),
        "--trust-config",
        &tc_str,
        "--high-water",
        &hw_str,
        "--operator-principal",
        "ops:alice",
    ]);
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(stderr_op_only.contains(
        "--authorization-ref and --operator-principal require --abandon-uncommitted-manual-reset"
    ));

    let ref_exact_128 = "A".repeat(munio_trust_anchor::MAX_AUTHORIZATION_REF_BYTES);
    let ref_over_129 = "A".repeat(munio_trust_anchor::MAX_AUTHORIZATION_REF_BYTES + 1);
    let ref_over_130 = "A".repeat(munio_trust_anchor::MAX_AUTHORIZATION_REF_BYTES + 2);
    for too_long in [&ref_over_129, &ref_over_130] {
        let (code, _, stderr_len) = run_cli_with_default_verifier(&[
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant_floor.as_str(),
            "--trust-config",
            &tc_str,
            "--high-water",
            &hw_str,
            "--abandon-uncommitted-manual-reset",
            "--authorization-ref",
            too_long.as_str(),
            "--operator-principal",
            "ops:alice",
        ]);
        assert_eq!(code, MunioExitCode::UsageError);
        assert!(stderr_len.contains("invalid --authorization-ref"));
    }
    // Exact 128-byte authorization_ref passes CLI validation and reaches store reconciliation
    // (where already-committed tenant_floor returns ValidationError, not UsageError).
    let (code, _, _) = run_cli_with_default_verifier_and_sink(
        &[
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant_floor.as_str(),
            "--trust-config",
            &tc_str,
            "--high-water",
            &hw_str,
            "--abandon-uncommitted-manual-reset",
            "--authorization-ref",
            ref_exact_128.as_str(),
            "--operator-principal",
            "ops:alice",
        ],
        std::sync::Arc::clone(&reset_audit_sink),
    );
    assert_eq!(code, MunioExitCode::ValidationError);

    // Deleting `.munio-highwater-reset-audit` is detected by `verify-log --high-water` when the
    // external reset-audit sink is configured!
    fs::remove_file(hw_dir.join(munio_trust_anchor::HIGH_WATER_RESET_AUDIT_FILE))?;
    let (code, _, stderr_deleted) = run_cli_with_default_verifier_and_sink(
        &[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant_floor.as_str(),
            "--trust-config",
            &tc_str,
            "--high-water",
            &hw_str,
        ],
        std::sync::Arc::clone(&reset_audit_sink),
    );
    assert_eq!(code, MunioExitCode::ValidationError);
    assert!(
        stderr_deleted.contains("missing") || stderr_deleted.contains("corrupt"),
        "stderr={stderr_deleted}"
    );

    // Trust-config MCJ-1 safe integer overflow rejections for profile_epoch and key_set_epoch.
    let over_safe = BoundCheckpointPolicy::MAX_SAFE_U64 + 1;
    let tc_json = sample_trust_config_json();
    let bad_profile_epoch_path = dir.path().join("bad-profile-epoch.json");
    write_restricted_file(
        &bad_profile_epoch_path,
        tc_json
            .replace(
                "\"profile\":\"hybrid-defense-in-depth\"",
                &format!("\"profile\":\"hybrid-defense-in-depth\",\"profile_epoch\":{over_safe}"),
            )
            .as_bytes(),
    )?;
    assert!(matches!(
        load_trust_config(&bad_profile_epoch_path),
        Err(ApproverError::InvalidTrustConfig(_))
    ));
    let bad_key_epoch_path = dir.path().join("bad-key-epoch.json");
    write_restricted_file(
        &bad_key_epoch_path,
        tc_json
            .replace(
                "\"key_set_epoch\":1",
                &format!("\"key_set_epoch\":{over_safe}"),
            )
            .as_bytes(),
    )?;
    assert!(matches!(
        load_trust_config(&bad_key_epoch_path),
        Err(ApproverError::InvalidTrustConfig(_))
    ));

    Ok(())
}

#[cfg(unix)]
#[test]
fn install_principal_file_no_replace_returns_outcome_uncertain_if_binding_vanishes_after_link()
-> TestResult {
    let dir = TempDir::new("principal-post-install-vanish")?;
    let anchor_dir = dir.path().join("anchor");
    create_test_restricted_dir(&anchor_dir)?;
    let handle = TrustedDirHandle::open_existing_optional(&anchor_dir)?
        .ok_or("expected anchor dir to exist")?;
    let principal_path = anchor_dir.join(APPROVER_PRINCIPAL_FILE);
    let _hook = principal_fault_injection::on_next_post_install_stat(move || {
        let _ = fs::remove_file(&principal_path);
    });
    let err = install_principal_file_no_replace(&handle, b"{\"binding\":true}\n")
        .err()
        .ok_or("expected OutcomeUncertain when binding disappears after link")?;
    assert!(
        matches!(err, ApproverError::OutcomeUncertain(_)),
        "expected OutcomeUncertain, got {err:?}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn principal_fault_injection_guards_clear_hooks_on_drop() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    {
        let _guard = principal_fault_injection::fail_next_unlink();
    }
    assert!(!principal_fault_injection::take_fail_next_unlink());

    let prelock_ran = Arc::new(AtomicBool::new(false));
    {
        let flag = Arc::clone(&prelock_ran);
        let _guard = principal_fault_injection::on_next_prelock_alias_scan(move || {
            flag.store(true, Ordering::SeqCst);
        });
    }
    principal_fault_injection::run_before_prelock_alias_scan();
    assert!(!prelock_ran.load(Ordering::SeqCst));

    let link_install_ran = Arc::new(AtomicBool::new(false));
    {
        let flag = Arc::clone(&link_install_ran);
        let _guard = principal_fault_injection::on_next_link_install(move || {
            flag.store(true, Ordering::SeqCst);
        });
    }
    principal_fault_injection::run_before_link_install();
    assert!(!link_install_ran.load(Ordering::SeqCst));

    let post_install_ran = Arc::new(AtomicBool::new(false));
    {
        let flag = Arc::clone(&post_install_ran);
        let _guard = principal_fault_injection::on_next_post_install_stat(move || {
            flag.store(true, Ordering::SeqCst);
        });
    }
    principal_fault_injection::run_before_post_install_stat();
    assert!(!post_install_ran.load(Ordering::SeqCst));

    let post_verify_ran = Arc::new(AtomicBool::new(false));
    {
        let flag = Arc::clone(&post_verify_ran);
        let _guard = principal_fault_injection::on_next_post_install_verify(move || {
            flag.store(true, Ordering::SeqCst);
        });
    }
    principal_fault_injection::run_before_post_install_verify();
    assert!(!post_verify_ran.load(Ordering::SeqCst));
}

#[test]
fn format_verified_log_text_line_keys_prefix_strictly_on_rollback_checked() -> TestResult {
    let bound = pid("anchor:fmt-test")?;
    let tenant = munio_contracts::ids::TenantId::parse("0196f200-5000-7000-8000-000000000005")?;
    let digest = munio_contracts::digest::Sha512Digest::from_bytes([0xab; 64]);

    let checked_with_hwm = crate::commands::VerifiedLogOutcome {
        tenant_id: tenant.clone(),
        log_present: true,
        entry_count: 3,
        rollback_checked: true,
        high_water_sequence: Some(2),
        latest_beyond_high_water: true,
    };
    let line_checked_hwm = crate::commands::format_verified_log_text_line(
        &bound,
        &checked_with_hwm,
        true,
        "authenticated_governed_rollback_checked",
        Some(&digest),
    );
    assert!(line_checked_hwm.starts_with("verified principal=anchor:fmt-test "));
    assert!(line_checked_hwm.contains("high_water_sequence=2 latest_beyond_high_water=true"));
    assert!(line_checked_hwm.contains(&format!(
        "pinned_governance_trust_root_digest={}",
        digest.to_hex()
    )));

    let checked_no_hwm = crate::commands::VerifiedLogOutcome {
        tenant_id: tenant.clone(),
        log_present: true,
        entry_count: 3,
        rollback_checked: true,
        high_water_sequence: None,
        latest_beyond_high_water: false,
    };
    let line_checked_no_hwm = crate::commands::format_verified_log_text_line(
        &bound,
        &checked_no_hwm,
        false,
        "authenticated_bootstrap_rollback_checked",
        None,
    );
    assert!(line_checked_no_hwm.starts_with("verified principal=anchor:fmt-test "));
    assert!(!line_checked_no_hwm.contains("high_water_sequence="));
    assert!(!line_checked_no_hwm.contains("pinned_governance_trust_root_digest="));

    let unchecked_with_hwm = crate::commands::VerifiedLogOutcome {
        tenant_id: tenant.clone(),
        log_present: true,
        entry_count: 3,
        rollback_checked: false,
        high_water_sequence: Some(2),
        latest_beyond_high_water: false,
    };
    let line_unchecked_hwm = crate::commands::format_verified_log_text_line(
        &bound,
        &unchecked_with_hwm,
        true,
        "authenticated_governed_without_rollback_check",
        None,
    );
    assert!(line_unchecked_hwm.starts_with("rollback_unchecked principal=anchor:fmt-test "));
    assert!(line_unchecked_hwm.contains("high_water_sequence=2 latest_beyond_high_water=false"));

    let unchecked_no_hwm = crate::commands::VerifiedLogOutcome {
        tenant_id: tenant,
        log_present: true,
        entry_count: 3,
        rollback_checked: false,
        high_water_sequence: None,
        latest_beyond_high_water: false,
    };
    let line_unchecked_no_hwm = crate::commands::format_verified_log_text_line(
        &bound,
        &unchecked_no_hwm,
        true,
        "authenticated_governed_without_rollback_check",
        None,
    );
    assert!(line_unchecked_no_hwm.starts_with("rollback_unchecked principal=anchor:fmt-test "));
    assert!(!line_unchecked_no_hwm.contains("high_water_sequence="));
    Ok(())
}

#[cfg(unix)]
#[test]
fn committed_output_failures_emit_explicit_stderr_notice_and_json_prevalidation_guards_mutations()
-> TestResult {
    use munio_contracts::ids::TenantId;
    use munio_contracts::mcj1::{JsonValue, MCJ1_MAX_SAFE_INT};
    use munio_trust_anchor::{
        AnchorAuthorityConfig, AnchoredFloorRecord, FileTenantHighWaterStore, GENESIS_PREV_DIGEST,
        KeySetEpochPolicy, TenantHighWaterStore,
    };

    // 1. Direct unit tests for committed JSON helpers (encode failure & safe-int range failure).
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let max_safe = u64::try_from(MCJ1_MAX_SAFE_INT)?;
    assert_eq!(
        crate::output::committed_json_non_negative_int(
            max_safe,
            "seq",
            &mut out_buf,
            &mut err_buf,
            "action=test_committed",
        ),
        Ok(JsonValue::Int(MCJ1_MAX_SAFE_INT))
    );
    assert!(out_buf.is_empty());
    assert!(err_buf.is_empty());
    assert_eq!(
        crate::output::committed_json_non_negative_int(
            max_safe + 1,
            "seq",
            &mut out_buf,
            &mut err_buf,
            "action=test_committed",
        ),
        Err(MunioExitCode::GeneralError)
    );
    let range_out = String::from_utf8_lossy(&out_buf);
    assert!(range_out.contains("\"reason\":\"committed_output_failed\""));
    assert!(range_out.contains("\"status\":\"error\""));
    assert!(range_out.contains("seq_exceeds_canonical_json_safe_int_range"));
    let range_err = String::from_utf8_lossy(&err_buf);
    assert!(range_err.contains("reason=committed_output_failed"));
    assert!(range_err.contains("action=test_committed"));
    assert!(range_err.contains("seq_exceeds_canonical_json_safe_int_range"));

    let mut ok_out = Vec::new();
    err_buf.clear();
    assert_eq!(
        crate::output::emit_committed_json(
            &mut ok_out,
            &mut err_buf,
            &JsonValue::Int(MCJ1_MAX_SAFE_INT + 1),
            "action=test_committed_json",
        ),
        MunioExitCode::GeneralError
    );
    let enc_out = String::from_utf8_lossy(&ok_out);
    assert!(enc_out.contains("\"reason\":\"committed_output_failed\""));
    assert!(enc_out.contains("\"status\":\"error\""));
    assert!(enc_out.contains("canonical_json_encode_failed"));
    let enc_err = String::from_utf8_lossy(&err_buf);
    assert!(enc_err.contains("reason=committed_output_failed"));
    assert!(enc_err.contains("action=test_committed_json"));
    assert!(enc_err.contains("canonical_json_encode_failed"));

    // 2. `anchor init -o json` with failing stdout emits explicit `committed_output_failed` on
    //    stderr while keeping persisted binding intact.
    let dir = TempDir::new("munio-committed-out-fail")?;
    let init_dir = dir.path().join("init-json");
    let trust_cfg_path = dir.path().join("trust.json");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let anchor_keys = sample_full_suite_bound_keys();
    let gov_keys = sample_governance_trust_root_keys();
    write_restricted_file(&trust_cfg_path, sample_trust_config_json().as_bytes())?;
    let init_dir_str = init_dir.to_string_lossy().into_owned();
    let tc_str = trust_cfg_path.to_string_lossy().into_owned();
    let init_json_args: Vec<OsString> = [
        "anchor",
        "init",
        "--anchor-dir",
        &init_dir_str,
        "--principal",
        "anchor:init-json-fail",
        "--exclude-principal",
        "mgmt:peer",
        "--trust-config",
        &tc_str,
        "-o",
        "json",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    let mut fail_out = FailingWriter::always_fail_write();
    let mut err_out = Vec::new();
    assert_eq!(
        run_os_with_context(&init_json_args, None, &mut fail_out, &mut err_out),
        MunioExitCode::GeneralError
    );
    let init_json_err = String::from_utf8_lossy(&err_out);
    assert!(init_json_err.contains("reason=committed_output_failed"));
    assert!(init_json_err.contains("action=anchor_init_committed"));
    assert!(init_json_err.contains("principal=anchor:init-json-fail"));
    assert_eq!(
        read_bound_principal_policy(&init_dir)?
            .authority_principal()
            .as_str(),
        "anchor:init-json-fail"
    );

    // 3. `anchor reconcile-pending-highwater`:
    //    (a) `-o json` with `--trusted-sequence > MCJ1_MAX_SAFE_INT` rejects BEFORE disk mutation,
    //        leaving pending state untouched.
    //    (b) Failing stdout on TrustedFloor (text & JSON) and AuditedManualTrustReset (text & JSON)
    //        emits explicit `reason=committed_output_failed` on stderr while disk mutation commits.
    let anchor_dir = dir.path().join("anchor-reconcile");
    let hw_dir = dir.path().join("hwm");
    let anchor_str = anchor_dir.to_string_lossy().into_owned();
    let hw_str = hw_dir.to_string_lossy().into_owned();
    let _ = FileTenantHighWaterStore::create(&hw_dir)?;
    let signing_keys: Vec<munio_custody::sign::SigningComponentKey> = suite
        .component_algorithms()
        .iter()
        .enumerate()
        .map(|(idx, &alg)| munio_custody::sign::SigningComponentKey {
            algorithm: String::from(alg),
            key_id: format!("anc-{idx}"),
            secret_key: munio_custody::secret::SecretVec::new(vec![0x33u8; 32]),
        })
        .collect();
    let pcfg = ApproverPrincipalConfig::new(pid("anchor:recon-fail")?, [pid("mgmt:recon-fail")?])?
        .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, anchor_keys.clone())])?
        .with_bound_trusted_governance_keys(&gov_keys)?
        .with_bound_governance_trust_root(sample_bound_governance_trust_root()?)
        .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
        .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;
    let auth_cfg = AnchorAuthorityConfig::new(suite, signing_keys)
        .with_high_water_store(std::sync::Arc::new(
            FileTenantHighWaterStore::open_existing(&hw_dir)?,
        ))
        .with_excluded_governance_keys(gov_keys)
        .with_tail_authenticator(
            munio_trust_anchor::AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, anchor_keys)],
                std::sync::Arc::new(AlwaysAcceptVerifier),
            )
            .with_expected_trust_root(sample_governance_trust_root_binding()?)
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
        );
    let mut host = ApproverAnchorHost::open(&anchor_dir, pcfg, auth_cfg, AlwaysAcceptSigner)?;

    let t_floor_text = TenantId::parse("0196f300-1000-7000-8000-000000000001")?;
    let t_floor_json = TenantId::parse("0196f300-1000-7000-8000-000000000002")?;
    let t_reset_text = TenantId::parse("0196f300-1000-7000-8000-000000000003")?;
    let t_reset_json = TenantId::parse("0196f300-1000-7000-8000-000000000004")?;
    let mut digests = BTreeMap::new();
    for t in [&t_floor_text, &t_floor_json] {
        let rec = AnchoredFloorRecord {
            tenant_id: t.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: munio_kernel::trust::FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 1,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: munio_contracts::digest::Sha512Digest::from_bytes([0x44; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        };
        let d = rec.checkpoint_digest()?;
        let _ = host.authority_mut().append_checkpoint(rec)?;
        digests.insert(t.clone(), d.to_hex());
    }
    drop(host);

    // Simulate pending uncommitted registrations for all four tenants.
    for t in [&t_floor_text, &t_floor_json] {
        fs::remove_file(
            hw_dir
                .join("tenants")
                .join(format!("{}.highwater", t.as_str())),
        )?;
    }
    write_restricted_file(&hw_dir.join(".munio-highwater-manifest"), b"")?;
    write_restricted_file(
        &hw_dir.join(".munio-highwater-pending"),
        format!(
            "{}\n{}\n{}\n{}\n",
            t_floor_text.as_str(),
            t_floor_json.as_str(),
            t_reset_text.as_str(),
            t_reset_json.as_str(),
        )
        .as_bytes(),
    )?;

    // (a) Pre-mutation JSON safe-int check rejects `--trusted-sequence > MCJ1_MAX_SAFE_INT`
    //     before mutating disk!
    let huge_seq = (max_safe + 1).to_string();
    let mut pre_out = Vec::new();
    let mut pre_err = Vec::new();
    let pre_code = run_os_with_default_verifier(
        &[
            OsString::from("anchor"),
            OsString::from("reconcile-pending-highwater"),
            OsString::from("--anchor-dir"),
            OsString::from(&anchor_str),
            OsString::from("--tenant"),
            OsString::from(t_floor_json.as_str()),
            OsString::from("--trust-config"),
            OsString::from(&tc_str),
            OsString::from("--high-water"),
            OsString::from(&hw_str),
            OsString::from("--trusted-sequence"),
            OsString::from(&huge_seq),
            OsString::from("--trusted-digest"),
            OsString::from(&digests[&t_floor_json]),
            OsString::from("-o"),
            OsString::from("json"),
        ],
        &AlwaysAcceptVerifier,
        &mut pre_out,
        &mut pre_err,
    );
    assert_eq!(pre_code, MunioExitCode::GeneralError);
    assert!(String::from_utf8_lossy(&pre_out).contains("json_encode_error"));
    assert!(
        fs::read_to_string(hw_dir.join(".munio-highwater-pending"))?
            .contains(t_floor_json.as_str())
    );

    // (b) Failing stdout after commit across text & JSON for both TrustedFloor & Reset modes.
    let fail_out_sink: std::sync::Arc<dyn HighWaterResetAuditSink> =
        std::sync::Arc::new(TestResetAuditSink::new());
    let d_text = digests[&t_floor_text].clone();
    let d_json = digests[&t_floor_json].clone();
    for (args, expected_action, expect_audit_seq) in [
        (
            vec![
                "anchor",
                "reconcile-pending-highwater",
                "--anchor-dir",
                &anchor_str,
                "--tenant",
                t_floor_text.as_str(),
                "--trust-config",
                &tc_str,
                "--high-water",
                &hw_str,
                "--trusted-sequence",
                "1",
                "--trusted-digest",
                &d_text,
            ],
            "action=completed_from_authenticated_log",
            None,
        ),
        (
            vec![
                "anchor",
                "reconcile-pending-highwater",
                "--anchor-dir",
                &anchor_str,
                "--tenant",
                t_floor_json.as_str(),
                "--trust-config",
                &tc_str,
                "--high-water",
                &hw_str,
                "--trusted-sequence",
                "1",
                "--trusted-digest",
                &d_json,
                "-o",
                "json",
            ],
            "action=completed_from_authenticated_log",
            None,
        ),
        (
            vec![
                "anchor",
                "reconcile-pending-highwater",
                "--anchor-dir",
                &anchor_str,
                "--tenant",
                t_reset_text.as_str(),
                "--trust-config",
                &tc_str,
                "--high-water",
                &hw_str,
                "--abandon-uncommitted-manual-reset",
                "--authorization-ref",
                "INC-FAIL-TEXT",
                "--operator-principal",
                "ops:fail-text",
            ],
            "action=abandoned_by_audited_manual_reset",
            Some(1u64),
        ),
        (
            vec![
                "anchor",
                "reconcile-pending-highwater",
                "--anchor-dir",
                &anchor_str,
                "--tenant",
                t_reset_json.as_str(),
                "--trust-config",
                &tc_str,
                "--high-water",
                &hw_str,
                "--abandon-uncommitted-manual-reset",
                "--authorization-ref",
                "INC-FAIL-JSON",
                "--operator-principal",
                "ops:fail-json",
                "-o",
                "json",
            ],
            "action=abandoned_by_audited_manual_reset",
            Some(2u64),
        ),
    ] {
        let os_args: Vec<OsString> = args.into_iter().map(OsString::from).collect();
        let mut fail_w = FailingWriter::fail_on_flush();
        let mut err_w = Vec::new();
        assert_eq!(
            run_os_with_default_verifier_and_sink(
                &os_args,
                &AlwaysAcceptVerifier,
                std::sync::Arc::clone(&fail_out_sink),
                &mut fail_w,
                &mut err_w,
            ),
            MunioExitCode::GeneralError
        );
        let msg = String::from_utf8_lossy(&err_w);
        assert!(msg.contains("reason=committed_output_failed"), "msg={msg}");
        assert!(msg.contains("reconciled=true"), "msg={msg}");
        assert!(msg.contains(expected_action), "msg={msg}");
        if let Some(seq) = expect_audit_seq {
            assert!(
                msg.contains(&format!("reset_audit_sequence={seq}")),
                "msg={msg}"
            );
        }
    }

    // All four mutations committed durably despite stdout failures.
    let pending_path = hw_dir.join(".munio-highwater-pending");
    assert!(!pending_path.exists() || fs::read_to_string(&pending_path)?.trim().is_empty());
    let hw_verify = FileTenantHighWaterStore::open_existing(&hw_dir)?;
    assert_eq!(hw_verify.load(&t_floor_text)?.map(|h| h.sequence), Some(1));
    assert_eq!(hw_verify.load(&t_floor_json)?.map(|h| h.sequence), Some(1));
    assert_eq!(hw_verify.load(&t_reset_text)?, None);
    assert_eq!(hw_verify.load(&t_reset_json)?, None);
    Ok(())
}

#[cfg(unix)]
#[test]
fn bind_or_verify_principal_post_link_failures_return_outcome_uncertain_and_oversized_leaves_no_dir()
-> TestResult {
    let dir = TempDir::new("munio-principal-hardening")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let anchor_keys = sample_full_suite_bound_keys();
    let gov_keys = sample_governance_trust_root_keys();
    let epoch_keys = [EpochTrustedKeys::new(1, anchor_keys.clone())];

    // 1. Oversized principal config fails BEFORE creating or initializing anchor_dir.
    let mut excluded = Vec::new();
    for idx in 0..400 {
        excluded.push(PrincipalId::parse(&format!(
            "mgmt:oversized-principal-{idx:04}-{}",
            "x".repeat(40)
        ))?);
    }
    let over_cfg = ApproverPrincipalConfig::new(pid("anchor:oversized")?, excluded)?
        .with_bound_epoch_trusted_keys(&epoch_keys)?
        .with_bound_trusted_governance_keys(&gov_keys)?
        .with_bound_governance_trust_root(sample_bound_governance_trust_root()?)
        .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
        .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;
    let untouched_dir = dir.path().join("untouched-oversized");
    assert_eq!(
        bind_anchor_principal(&untouched_dir, &over_cfg),
        Err(ApproverError::InvalidTrustConfig(
            "approver principal binding exceeds maximum byte size"
        ))
    );
    assert!(
        !untouched_dir.exists(),
        "oversized config must fail before creating anchor directory"
    );

    // 2. Post-link nlink != 1 returns OutcomeUncertain (not InvalidAnchorDir).
    let hardlink_dir = dir.path().join("post-link-nlink");
    let valid_cfg = ApproverPrincipalConfig::new(pid("anchor:post-link")?, [pid("mgmt:peer")?])?
        .with_bound_epoch_trusted_keys(&epoch_keys)?
        .with_bound_trusted_governance_keys(&gov_keys)?
        .with_bound_governance_trust_root(sample_bound_governance_trust_root()?)
        .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
        .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;
    let hardlink_target = hardlink_dir.join(APPROVER_PRINCIPAL_FILE);
    let hardlink_alias = dir.path().join("external-alias");
    let _stat_hook = principal_fault_injection::on_next_post_install_stat(move || {
        let _ = fs::hard_link(&hardlink_target, &hardlink_alias);
    });
    let hardlink_err = bind_anchor_principal(&hardlink_dir, &valid_cfg)
        .err()
        .ok_or("expected OutcomeUncertain when hard link appears after installation")?;
    assert!(
        matches!(hardlink_err, ApproverError::OutcomeUncertain(_)),
        "expected OutcomeUncertain, got {hardlink_err:?}"
    );

    // 3. Post-install read-back failure returns OutcomeUncertain (not CorruptPrincipalBinding).
    let verify_fail_dir = dir.path().join("post-install-verify");
    let verify_target = verify_fail_dir.join(APPROVER_PRINCIPAL_FILE);
    let _verify_hook = principal_fault_injection::on_next_post_install_verify(move || {
        let _ = fs::remove_file(&verify_target);
    });
    let verify_err = bind_anchor_principal(&verify_fail_dir, &valid_cfg)
        .err()
        .ok_or("expected OutcomeUncertain when post-install verification fails")?;
    assert!(
        matches!(verify_err, ApproverError::OutcomeUncertain(_)),
        "expected OutcomeUncertain, got {verify_err:?}"
    );

    // 4. Racing writer installs conflicting principal before our link (`installed == false`):
    //    bind_anchor_principal returns PrincipalMismatch directly, NOT OutcomeUncertain.
    let race_dir = dir.path().join("race-existing");
    let racer_cfg = ApproverPrincipalConfig::new(pid("anchor:racer")?, [pid("mgmt:peer")?])?
        .with_bound_epoch_trusted_keys(&epoch_keys)?
        .with_bound_trusted_governance_keys(&gov_keys)?
        .with_bound_governance_trust_root(sample_bound_governance_trust_root()?)
        .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
        .with_bound_checkpoint_policy(sample_bound_checkpoint_policy())?;
    let racer_bytes = serialize_principal_policy(&racer_cfg)?;
    let race_target = race_dir.join(APPROVER_PRINCIPAL_FILE);
    let _link_hook = principal_fault_injection::on_next_link_install(move || {
        let _ = write_restricted_file(&race_target, &racer_bytes);
    });
    assert_eq!(
        bind_anchor_principal(&race_dir, &valid_cfg),
        Err(ApproverError::PrincipalMismatch {
            bound: pid("anchor:racer")?,
            requested: pid("anchor:post-link")?,
        })
    );
    Ok(())
}

#[test]
fn cli_rejects_leading_zero_max_log_bytes() {
    for raw in ["0", "00", "007", "01024"] {
        let args: Vec<OsString> = [
            "anchor",
            "verify-log",
            "--anchor-dir",
            "/nonexistent",
            "--tenant",
            "0196f200-5000-7000-8000-000000000001",
            "--max-log-bytes",
            raw,
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_os_with_context(&args, None, &mut out, &mut err),
            MunioExitCode::UsageError,
            "raw={raw} must fail with UsageError"
        );
    }
}

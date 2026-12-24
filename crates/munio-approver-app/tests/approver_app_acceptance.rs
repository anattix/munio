//! Acceptance tests for `munio-approver-app` (`anchor_authority_principal` and CLI isolation).

#![cfg(unix)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use munio_approver_app::{
    APPROVER_PRINCIPAL_FILE, AnchorVerificationContext, ApproverAnchorHost, ApproverError,
    ApproverPrincipalConfig, BoundAnchorKey, BoundCheckpointPolicy, BoundGovernanceTrustRoot,
    bind_anchor_principal, read_bound_principal, read_bound_principal_policy, run_os_with_context,
    run_os_with_verifier,
};
use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::{MunioExitCode, PrincipalId, TenantId};
use munio_crypto::digest::try_sha512_parts;
use munio_crypto::registry::{AssuranceLabel, CryptoProfile, SignatureSuite};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::{
    GovernanceTrustRootEntry, GovernanceTrustRootRegister, TrustedComponentKey,
};
use munio_custody::secret::SecretVec;
use munio_custody::sign::{CustodySignError, SignatureSigner, SigningComponentKey};
use munio_kernel::trust::FloorVector;
use munio_trust_anchor::{
    AnchorAuthorityConfig, AnchorId, AnchorTailAuthenticator, AnchoredFloorRecord,
    CheckpointTrustBinding, CheckpointTrustPolicy, EpochTrustedKeys, FileAnchorAuthority,
    FileTenantHighWaterStore, GENESIS_PREV_DIGEST, HIGH_WATER_RESET_AUDIT_FILE,
    HighWaterResetAuditHead, HighWaterResetAuditRecord, HighWaterResetAuditSink, HighWaterStoreId,
    KeySetEpochPolicy, TrustAnchorError,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct HermeticTempDir(PathBuf);

fn create_test_restricted_dir(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::DirBuilderExt as _;
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(path)
}

impl HermeticTempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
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

        let pid = std::process::id();
        let mut last_err = std::io::Error::other("no safe temporary directory root available");
        for base in candidates {
            if let Err(err) =
                munio_trust_anchor::fs_guard::TrustedDirHandle::open_or_create_dir_all(&base)
            {
                last_err = std::io::Error::other(err.to_string());
                continue;
            }
            for _ in 0..64 {
                let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
                let path = base.join(format!("{prefix}-{pid}-{seq}"));
                match create_test_restricted_dir(&path) {
                    Ok(()) => return Ok(Self(path)),
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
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

fn write_restricted_file(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create(true).mode(0o600);
    opts.truncate(true);
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

impl Drop for HermeticTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Clone, Copy)]
struct DeterministicSigner;

impl DeterministicSigner {
    fn expected_pk_len(algorithm: &str) -> usize {
        match algorithm {
            "ed25519" => 32,
            "ml-dsa-65" => 1952,
            "ml-dsa-87" => 2592,
            "slh-dsa-sha2-192s" => 48,
            "slh-dsa-sha2-256s" => 64,
            _ => 32,
        }
    }

    fn derive_pk(algorithm: &str, secret_key: &[u8]) -> Vec<u8> {
        let target_len = Self::expected_pk_len(algorithm);
        let mut out = Vec::with_capacity(target_len);
        let mut counter = 0u32;
        while out.len() < target_len {
            let ctr = counter.to_be_bytes();
            let block = try_sha512_parts(&[
                b"munio.approver.accept.pk.v1",
                algorithm.as_bytes(),
                secret_key,
                &ctr,
            ])
            .map(|d| *d.as_bytes())
            .unwrap_or([0u8; 64]);
            let need = (target_len - out.len()).min(block.len());
            out.extend_from_slice(&block[..need]);
            counter = counter.saturating_add(1);
        }
        out
    }

    fn signing_keys(suite: SignatureSuite) -> Vec<SigningComponentKey> {
        suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, &alg)| {
                let key_id = format!("approver-{idx}-{alg}");
                let sk = format!("sk-approver-{alg}-{idx}").into_bytes();
                SigningComponentKey {
                    algorithm: String::from(alg),
                    key_id,
                    secret_key: SecretVec::new(sk),
                }
            })
            .collect()
    }

    fn signing_keys_tagged(suite: SignatureSuite, tag: &str) -> Vec<SigningComponentKey> {
        suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, &alg)| {
                let key_id = format!("{tag}-{idx}-{alg}");
                let sk = format!("sk-{tag}-{alg}-{idx}").into_bytes();
                SigningComponentKey {
                    algorithm: String::from(alg),
                    key_id,
                    secret_key: SecretVec::new(sk),
                }
            })
            .collect()
    }

    fn trusted_keys_tagged(suite: SignatureSuite, tag: &str) -> Vec<TrustedComponentKey> {
        suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, &alg)| {
                let key_id = format!("{tag}-{idx}-{alg}");
                let sk = format!("sk-{tag}-{alg}-{idx}").into_bytes();
                TrustedComponentKey {
                    algorithm: String::from(alg),
                    key_id,
                    public_key: Self::derive_pk(alg, &sk),
                }
            })
            .collect()
    }

    fn trusted_keys_json(keys: &[TrustedComponentKey]) -> String {
        keys.iter()
            .map(|k| {
                format!(
                    "{{\"algorithm\":\"{}\",\"key_id\":\"{}\",\"public_key_hex\":\"{}\"}}",
                    k.algorithm,
                    k.key_id,
                    Self::hex_encode(&k.public_key)
                )
            })
            .collect::<Vec<_>>()
            .join(",")
    }

    fn trusted_keys(suite: SignatureSuite) -> Vec<TrustedComponentKey> {
        suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, &alg)| {
                let key_id = format!("approver-{idx}-{alg}");
                let sk = format!("sk-approver-{alg}-{idx}").into_bytes();
                TrustedComponentKey {
                    algorithm: String::from(alg),
                    key_id,
                    public_key: Self::derive_pk(alg, &sk),
                }
            })
            .collect()
    }

    fn hex_encode(bytes: &[u8]) -> String {
        const LUT: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(char::from(LUT[usize::from(b >> 4)]));
            out.push(char::from(LUT[usize::from(b & 0x0f)]));
        }
        out
    }

    fn default_governance_trust_root_keys(suite: SignatureSuite) -> Vec<TrustedComponentKey> {
        suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, &alg)| TrustedComponentKey {
                algorithm: String::from(alg),
                key_id: format!("gov-distinct-{idx}"),
                public_key: vec![0x42 + u8::try_from(idx).unwrap_or(0); Self::expected_pk_len(alg)],
            })
            .collect()
    }

    fn default_governance_trust_root_binding(
        suite: SignatureSuite,
    ) -> Result<munio_crypto::registry::GovernanceTrustRootBinding, Box<dyn std::error::Error>>
    {
        let reg =
            GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
                root_epoch: 1,
                governance_suite: suite,
                trusted_keys: Self::default_governance_trust_root_keys(suite),
            }])?;
        Ok(reg.active_root().binding())
    }

    fn default_governance_trust_root_json(suite: SignatureSuite) -> String {
        let keys = Self::default_governance_trust_root_keys(suite);
        format!(
            "{{\"governance_suite\":\"{}\",\"root_epoch\":1,\"trusted_keys\":[{}]}}",
            suite.as_str(),
            Self::trusted_keys_json(&keys),
        )
    }

    fn trust_config_json(suite: SignatureSuite, include_overlapping_gov: bool) -> String {
        let mut trusted = Vec::new();
        for (idx, &alg) in suite.component_algorithms().iter().enumerate() {
            let key_id = format!("approver-{idx}-{alg}");
            let sk = format!("sk-approver-{alg}-{idx}").into_bytes();
            let pk = Self::derive_pk(alg, &sk);
            trusted.push(format!(
                "{{\"algorithm\":\"{alg}\",\"key_id\":\"{key_id}\",\"public_key_hex\":\"{}\"}}",
                Self::hex_encode(&pk)
            ));
        }
        let gov = if include_overlapping_gov {
            trusted[0].clone()
        } else {
            let gov_pk = Self::hex_encode(&[0x42u8; 32]);
            format!(
                "{{\"algorithm\":\"ed25519\",\"key_id\":\"gov-distinct-0\",\"public_key_hex\":\"{gov_pk}\"}}"
            )
        };
        let gov_root_json = Self::default_governance_trust_root_json(suite);
        format!(
            "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{}]}}],\"governance_keys\":[{gov}],\"governance_trust_root\":{gov_root_json},\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
            trusted.join(","),
            suite.as_str(),
        )
    }
}

impl SignatureSigner for DeterministicSigner {
    fn sign_component(
        &self,
        algorithm: &str,
        secret_key: &[u8],
        message: &[u8],
        context: Option<&[u8]>,
    ) -> Result<Vec<u8>, CustodySignError> {
        let pk = Self::derive_pk(algorithm, secret_key);
        let ctx_flag = [u8::from(context.is_some())];
        let ctx_bytes = context.unwrap_or(b"");
        Ok(try_sha512_parts(&[
            b"munio.approver.accept.sig.v1",
            algorithm.as_bytes(),
            &pk,
            &ctx_flag,
            ctx_bytes,
            message,
        ])
        .map(|d| d.as_bytes().to_vec())
        .unwrap_or_default())
    }
}

impl SignatureVerifier for DeterministicSigner {
    fn verify_component(
        &self,
        algorithm: &str,
        public_key: &[u8],
        message: &[u8],
        context: Option<&[u8]>,
        signature: &[u8],
    ) -> bool {
        let ctx_flag = [u8::from(context.is_some())];
        let ctx_bytes = context.unwrap_or(b"");
        let expected = try_sha512_parts(&[
            b"munio.approver.accept.sig.v1",
            algorithm.as_bytes(),
            public_key,
            &ctx_flag,
            ctx_bytes,
            message,
        ])
        .map(|d| d.as_bytes().to_vec())
        .unwrap_or_default();
        expected == signature
    }
}

fn run_cli(args: &[&str]) -> Result<(MunioExitCode, String, String), std::string::FromUtf8Error> {
    let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run_os_with_context(&os_args, None, &mut stdout, &mut stderr);
    Ok((code, String::from_utf8(stdout)?, String::from_utf8(stderr)?))
}

fn default_pinned_checkpoint_policy() -> CheckpointTrustPolicy {
    CheckpointTrustPolicy::Pinned(CheckpointTrustBinding {
        trust_root_id: 1,
        role_id: 1,
    })
}

fn default_bound_checkpoint_policy() -> Result<BoundCheckpointPolicy, ApproverError> {
    BoundCheckpointPolicy::new(1, 1, 1, 1)
}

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

fn run_cli_with_verifier(
    args: &[&str],
    expected_anchor_id: AnchorId,
    verifier: Option<&dyn SignatureVerifier>,
) -> Result<(MunioExitCode, String, String), std::string::FromUtf8Error> {
    let owned: Vec<OsString> = args.iter().map(OsString::from).collect();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let expected_keys = vec![EpochTrustedKeys::new(
        1,
        DeterministicSigner::trusted_keys(suite),
    )];
    let Ok(expected_root) = DeterministicSigner::default_governance_trust_root_binding(suite)
    else {
        return Ok((MunioExitCode::GeneralError, String::new(), String::new()));
    };
    let code = match verifier {
        Some(v) => run_os_with_verifier(
            &owned,
            v,
            expected_anchor_id,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            &expected_keys,
            default_pinned_checkpoint_policy(),
            KeySetEpochPolicy::Exact(1),
            &expected_root,
            &mut stdout,
            &mut stderr,
        ),
        None => run_os_with_context(&owned, None, &mut stdout, &mut stderr),
    };
    Ok((code, String::from_utf8(stdout)?, String::from_utf8(stderr)?))
}

#[test]
fn anchor_authority_principal() -> TestResult {
    let dir = HermeticTempDir::new("munio-approver-principal")?;
    let anchor_dir = dir.path().join("anchor-isolated");
    let anchor_principal = PrincipalId::parse("anchor:independent-approver-1")?;
    let mgmt_principal = PrincipalId::parse("mgmt:munio-server-1")?;
    let repo_principal = PrincipalId::parse("repo:backup-restore-1")?;

    // 1. Overlapping principal is rejected at construction time.
    let overlap_res = ApproverPrincipalConfig::new(
        mgmt_principal.clone(),
        [mgmt_principal.clone(), repo_principal.clone()],
    );
    assert_eq!(
        overlap_res,
        Err(ApproverError::PrincipalOverlap {
            principal: mgmt_principal.clone()
        })
    );

    // 2. Distinct principal opens ApproverAnchorHost cleanly and appends a checkpoint.
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let trusted_keys = DeterministicSigner::trusted_keys(suite);
    let gov_keys = DeterministicSigner::default_governance_trust_root_keys(suite);
    let gov_root = DeterministicSigner::default_governance_trust_root_binding(suite)?;
    let pcfg = ApproverPrincipalConfig::new(
        anchor_principal.clone(),
        [mgmt_principal.clone(), repo_principal.clone()],
    )?
    .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, trusted_keys.clone())])?
    .with_bound_trusted_governance_keys(&gov_keys)?
    .with_bound_governance_trust_root(munio_approver_app::BoundGovernanceTrustRoot::from_binding(
        &gov_root,
    ))
    .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
    .with_bound_checkpoint_policy(default_bound_checkpoint_policy()?)?;
    let hw_dir = dir.path().join("highwater-isolated");
    let hw_store = Arc::new(FileTenantHighWaterStore::create(&hw_dir)?);
    let authority_cfg = AnchorAuthorityConfig::new(suite, DeterministicSigner::signing_keys(suite))
        .with_high_water_store(hw_store)
        .with_excluded_governance_keys(gov_keys.clone())
        .with_tail_authenticator(
            AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, trusted_keys.clone())],
                Arc::new(DeterministicSigner),
            )
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1))
            .with_expected_trust_root(gov_root),
        );
    let mut host = ApproverAnchorHost::open(&anchor_dir, pcfg, authority_cfg, DeterministicSigner)?;
    let anchor_id = host.authority().anchor_id();
    assert_eq!(host.principal(), &anchor_principal);
    assert!(host.assert_principal_isolated(&mgmt_principal).is_ok());
    assert!(host.assert_principal_isolated(&repo_principal).is_ok());
    assert_eq!(
        host.assert_principal_isolated(&anchor_principal),
        Err(ApproverError::PrincipalOverlap {
            principal: anchor_principal.clone()
        })
    );
    assert_eq!(
        read_bound_principal(&anchor_dir),
        Ok(anchor_principal.clone())
    );
    let persisted_policy = read_bound_principal_policy(&anchor_dir)?;
    assert!(
        persisted_policy
            .excluded_principals()
            .contains(&mgmt_principal)
    );
    assert!(
        persisted_policy
            .excluded_principals()
            .contains(&repo_principal)
    );
    assert_eq!(host.principal_policy(), &persisted_policy);

    let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789c0")?;
    let rec = AnchoredFloorRecord {
        tenant_id: tenant.clone(),
        trust_root_id: 1,
        role_id: 1,
        sequence: 1,
        floors: FloorVector {
            trust_floor: 1,
            revocation_epoch: 1,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 1,
        state_digest: Sha512Digest::from_bytes([0xab; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    };
    let ack = host.authority_mut().append_checkpoint(rec)?;
    assert_eq!(ack.coordinate.sequence, 1);
    assert!(host.authority().root().ends_with("anchor-isolated"));

    // 3. Rebinding the same anchor directory to a different principal fails closed with Conflict.
    let other_principal = PrincipalId::parse("anchor:other-approver-2")?;
    let other_cfg = ApproverPrincipalConfig::new(other_principal.clone(), [mgmt_principal])?
        .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, trusted_keys)])?
        .with_bound_trusted_governance_keys(&gov_keys)?
        .with_bound_governance_trust_root(
            munio_approver_app::BoundGovernanceTrustRoot::from_binding(&gov_root),
        )
        .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
        .with_bound_checkpoint_policy(default_bound_checkpoint_policy()?)?;
    let rebind_res = bind_anchor_principal(&anchor_dir, &other_cfg);
    assert_eq!(
        rebind_res,
        Err(ApproverError::PrincipalMismatch {
            bound: anchor_principal,
            requested: other_principal,
        })
    );

    // 4. CLI status, inspect-log, and authenticated verify-log inspect and authenticate the log.
    let anchor_str = anchor_dir.to_string_lossy().into_owned();
    let (code, out, err) = run_cli(&[
        "anchor",
        "status",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        tenant.as_str(),
        "-o",
        "json",
    ])?;
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains("\"principal\":\"anchor:independent-approver-1\""));
    assert!(out.contains("\"log_present\":true"));
    assert!(out.contains("\"entries\":1"));
    assert!(out.contains("\"latest_sequence\":1"));
    assert!(out.contains("\"authenticated\":false"));
    assert!(out.contains("\"verification_mode\":\"structural_only\""));

    let (code, out, err) = run_cli(&[
        "anchor",
        "inspect-log",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        tenant.as_str(),
        "-o",
        "text",
    ])?;
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains("structurally_consistent principal=anchor:independent-approver-1"));
    assert!(out.contains("entries=1"));
    assert!(out.contains("governance_separation_enforced=true"));
    assert!(out.contains("authenticated=false"));
    assert!(out.contains("verification_mode=structural_only"));

    let (code, out, err) = run_cli(&[
        "anchor",
        "inspect-log",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        tenant.as_str(),
        "-o",
        "json",
    ])?;
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains("\"structurally_consistent\":true"));
    assert!(out.contains("\"governance_separation_enforced\":true"));
    assert!(out.contains("\"authenticated\":false"));
    assert!(out.contains("\"verification_mode\":\"structural_only\""));
    assert!(out.contains("\"entries\":1"));

    let trust_cfg_path = dir.path().join("trust.json");
    write_restricted_file(
        &trust_cfg_path,
        DeterministicSigner::trust_config_json(suite, false).as_bytes(),
    )?;
    let trust_cfg_str = trust_cfg_path.to_string_lossy().into_owned();

    // Standalone CLI (`run_os_with_context` without a verifier context) does not expose
    // `verify-log` and rejects it as an unknown anchor subcommand with UsageError.
    let (code, _, err) = run_cli(&[
        "anchor",
        "verify-log",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        tenant.as_str(),
        "--trust-config",
        &trust_cfg_str,
        "--no-rollback-check",
    ])?;
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(err.contains("unknown anchor subcommand"));

    // Omitting both --high-water and --no-rollback-check fails closed with UsageError.
    let (code, _, err) = run_cli_with_verifier(
        &[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant.as_str(),
            "--trust-config",
            &trust_cfg_str,
        ],
        anchor_id,
        Some(&DeterministicSigner),
    )?;
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(err.contains("--high-water"));
    assert!(err.contains("--no-rollback-check"));

    // With a cryptographic verifier backend and explicit --no-rollback-check, verify-log
    // authenticates every signature and explicitly reports that rollback checking was not enabled.
    let (code, out, err) = run_cli_with_verifier(
        &[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant.as_str(),
            "--trust-config",
            &trust_cfg_str,
            "--no-rollback-check",
            "-o",
            "text",
        ],
        anchor_id,
        Some(&DeterministicSigner),
    )?;
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains("rollback_unchecked principal=anchor:independent-approver-1"));
    assert!(out.contains("governance_separation_enforced=true"));
    assert!(out.contains("verification_mode=authenticated_governed_without_rollback_check"));
    assert!(out.contains("entries=1"));

    let (code, out, err) = run_cli_with_verifier(
        &[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant.as_str(),
            "--trust-config",
            &trust_cfg_str,
            "--no-rollback-check",
            "-o",
            "json",
        ],
        anchor_id,
        Some(&DeterministicSigner),
    )?;
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains("\"verified\":false"));
    assert!(out.contains("\"governance_separation_enforced\":true"));
    assert!(
        out.contains("\"verification_mode\":\"authenticated_governed_without_rollback_check\"")
    );
    assert!(out.contains("\"rollback_checked\":false"));
    assert!(!out.contains("\"high_water_sequence\""));
    assert!(!out.contains("\"latest_beyond_high_water\""));

    // With --high-water, verify-log performs read-only rollback/deletion verification against the
    // authority's persisted high-water store.
    let hw_str = hw_dir.to_string_lossy().into_owned();
    let (code, out, err) = run_cli_with_verifier(
        &[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant.as_str(),
            "--trust-config",
            &trust_cfg_str,
            "--high-water",
            &hw_str,
            "-o",
            "json",
        ],
        anchor_id,
        Some(&DeterministicSigner),
    )?;
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains("\"verified\":true"));
    assert!(out.contains("\"governance_separation_enforced\":true"));
    assert!(out.contains("\"verification_mode\":\"authenticated_governed_rollback_checked\""));
    assert!(out.contains("\"rollback_checked\":true"));
    assert!(out.contains("\"high_water_sequence\":1"));
    assert!(out.contains("\"latest_beyond_high_water\":false"));

    // Combining --high-water and --no-rollback-check fails closed with UsageError.
    let (code, _, _) = run_cli_with_verifier(
        &[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant.as_str(),
            "--trust-config",
            &trust_cfg_str,
            "--high-water",
            &hw_str,
            "--no-rollback-check",
        ],
        anchor_id,
        Some(&DeterministicSigner),
    )?;
    assert_eq!(code, MunioExitCode::UsageError);

    // Trust config with an attacker-substituted trusted key fails closed with PolicyRefused.
    let wrong_key_cfg_path = dir.path().join("trust-wrong-key.json");
    let mut wrong_json = DeterministicSigner::trust_config_json(suite, false);
    wrong_json = wrong_json.replace("approver-0-ed25519", "attacker-0-ed25519");
    write_restricted_file(&wrong_key_cfg_path, wrong_json.as_bytes())?;
    let wrong_key_cfg_str = wrong_key_cfg_path.to_string_lossy().into_owned();
    let (code, out, _) = run_cli_with_verifier(
        &[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant.as_str(),
            "--trust-config",
            &wrong_key_cfg_str,
            "--no-rollback-check",
            "-o",
            "json",
        ],
        anchor_id,
        Some(&DeterministicSigner),
    )?;
    assert_eq!(code, MunioExitCode::PolicyRefused);
    assert!(out.contains("\"reason\":\"trust_config_key_mismatch\""));

    // Overlapping governance key in trust config fails closed with PolicyRefused (exit 7).
    let overlap_cfg_path = dir.path().join("trust-overlap.json");
    write_restricted_file(
        &overlap_cfg_path,
        DeterministicSigner::trust_config_json(suite, true).as_bytes(),
    )?;
    let overlap_cfg_str = overlap_cfg_path.to_string_lossy().into_owned();
    let (code, overlap_out, _) = run_cli_with_verifier(
        &[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant.as_str(),
            "--trust-config",
            &overlap_cfg_str,
            "--no-rollback-check",
            "-o",
            "json",
        ],
        anchor_id,
        Some(&DeterministicSigner),
    )?;
    assert_eq!(code, MunioExitCode::PolicyRefused);
    assert!(
        overlap_out.contains("\"reason\":\"governance_key_overlap\""),
        "expected governance_key_overlap reason, got: {overlap_out}"
    );

    // Tamper one signature hex byte inside the persisted tenant log: inspect-log still sees valid
    // structure, whereas verify-log MUST fail closed with ValidationError!
    let log_path = anchor_dir
        .join("tenants")
        .join(format!("{}.anchor.log", tenant.as_str()));
    let original_log = fs::read_to_string(&log_path)?;
    let mut tampered = original_log.clone();
    let last_pipe = tampered.rfind('|').ok_or("missing pipe")?;
    let sig_pos = last_pipe + 1;
    let replacement = if tampered.as_bytes()[sig_pos] == b'0' {
        "1"
    } else {
        "0"
    };
    tampered.replace_range(sig_pos..=sig_pos, replacement);
    write_restricted_file(&log_path, tampered.as_bytes())?;

    let (code_inspect, _, _) = run_cli(&[
        "anchor",
        "inspect-log",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        tenant.as_str(),
    ])?;
    assert_eq!(code_inspect, MunioExitCode::Ok);

    let (code_verify, _, _) = run_cli_with_verifier(
        &[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant.as_str(),
            "--trust-config",
            &trust_cfg_str,
            "--no-rollback-check",
        ],
        anchor_id,
        Some(&DeterministicSigner),
    )?;
    assert_eq!(code_verify, MunioExitCode::ValidationError);
    Ok(())
}

#[test]
fn cli_anchor_init_status_verify_serve_and_error_paths() -> TestResult {
    let dir = HermeticTempDir::new("munio-approver-cli")?;
    let anchor_dir = dir.path().join("cli-anchor");
    let anchor_str = anchor_dir.to_string_lossy().into_owned();
    let tenant = "0193a8b2-7c4d-7e01-8a9b-0123456789c1";

    // Help and version surfaces (bare invocation writes usage to stderr with UsageError).
    let (code, out, err) = run_cli(&[])?;
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(out.is_empty());
    assert!(err.contains("munio-approve"));

    let (code, out, _) = run_cli(&["--help"])?;
    assert_eq!(code, MunioExitCode::Ok);
    assert!(out.contains("anchor init"));
    assert!(out.contains("anchor status"));
    assert!(out.contains("anchor inspect-log"));
    assert!(!out.contains("munio-approve anchor verify-log"));
    assert!(!out.contains("anchor serve"));
    assert!(out.contains("EXIT CODES:"));

    let expected_features = munio_trust_anchor::COMPILED_RESTRICTED_FEATURES;
    #[cfg(feature = "bootstrap-empty-governance")]
    assert!(expected_features.contains(&"bootstrap-empty-governance"));
    #[cfg(not(feature = "bootstrap-empty-governance"))]
    assert!(!expected_features.contains(&"bootstrap-empty-governance"));
    let expected_text_features = if expected_features.is_empty() {
        String::from(" features=none")
    } else {
        format!(" features={}", expected_features.join(","))
    };
    let expected_json_features = format!(
        "\"compiled_features\":[{}]",
        expected_features
            .iter()
            .map(|f| format!("\"{f}\""))
            .collect::<Vec<_>>()
            .join(",")
    );

    let (code, out, _) = run_cli(&["version"])?;
    assert_eq!(code, MunioExitCode::Ok);
    assert!(out.starts_with("munio-approve "));
    assert!(
        out.contains(&expected_text_features),
        "expected {expected_text_features} in {out}"
    );

    let (code, out, _) = run_cli(&["version", "-o", "json"])?;
    assert_eq!(code, MunioExitCode::Ok);
    assert!(out.contains("\"binary\":\"munio-approve\""));
    assert!(
        out.contains(&expected_json_features),
        "expected {expected_json_features} in {out}"
    );

    let (code, _, _) = run_cli(&["version", "-o", "yaml"])?;
    assert_eq!(code, MunioExitCode::UsageError);

    let (code, _, _) = run_cli(&["version", "--unknown"])?;
    assert_eq!(code, MunioExitCode::UsageError);

    let (code, _, _) = run_cli(&["version", "-o"])?;
    assert_eq!(code, MunioExitCode::UsageError);

    let (code, _, _) = run_cli(&["unknown-cmd"])?;
    assert_eq!(code, MunioExitCode::UsageError);

    let (code, _, _) = run_cli(&["anchor"])?;
    assert_eq!(code, MunioExitCode::UsageError);

    let (code, _, _) = run_cli(&["anchor", "bogus"])?;
    assert_eq!(code, MunioExitCode::UsageError);

    let trust_cfg_path = dir.path().join("cli-trust.json");
    write_restricted_file(
        &trust_cfg_path,
        DeterministicSigner::trust_config_json(SignatureSuite::Mns3Ed25519MlDsa65Slh192s, false)
            .as_bytes(),
    )?;
    let trust_cfg_str = trust_cfg_path.to_string_lossy().into_owned();

    // Overlap refusal via CLI `anchor init`.
    let (code, _, err) = run_cli(&[
        "anchor",
        "init",
        "--anchor-dir",
        &anchor_str,
        "--principal",
        "mgmt:shared",
        "--exclude-principal",
        "mgmt:shared",
        "--trust-config",
        &trust_cfg_str,
    ])?;
    assert_eq!(code, MunioExitCode::PolicyRefused);
    assert!(err.contains("distinct"));

    // Valid CLI `anchor init` in text and idempotent re-init in JSON.
    let (code, out, err) = run_cli(&[
        "anchor",
        "init",
        "--anchor-dir",
        &anchor_str,
        "--principal",
        "anchor:isolated-cli",
        "--exclude-principal",
        "mgmt:server",
        "--trust-config",
        &trust_cfg_str,
    ])?;
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains("anchor:isolated-cli"));

    let (code, out, _) = run_cli(&[
        "anchor",
        "init",
        "--anchor-dir",
        &anchor_str,
        "--principal",
        "anchor:isolated-cli",
        "--exclude-principal",
        "mgmt:server",
        "--trust-config",
        &trust_cfg_str,
        "-o",
        "json",
    ])?;
    assert_eq!(code, MunioExitCode::Ok);
    assert!(out.contains("\"status\":\"already_bound\""));
    assert!(out.contains("\"excluded_principals\":[\"mgmt:server\"]"));

    // Re-init with mismatched excluded principals fails closed with Conflict.
    let (code, out, err) = run_cli(&[
        "anchor",
        "init",
        "--anchor-dir",
        &anchor_str,
        "--principal",
        "anchor:isolated-cli",
        "--allow-no-excluded-principals",
        "--trust-config",
        &trust_cfg_str,
        "-o",
        "json",
    ])?;
    assert_eq!(code, MunioExitCode::Conflict);
    assert!(out.contains("\"status\":\"error\""));
    assert!(err.is_empty());

    // Conflicting principal on existing dir -> Conflict.
    let (code, _, _) = run_cli(&[
        "anchor",
        "init",
        "--anchor-dir",
        &anchor_str,
        "--principal",
        "anchor:different",
        "--exclude-principal",
        "mgmt:server",
        "--trust-config",
        &trust_cfg_str,
    ])?;
    assert_eq!(code, MunioExitCode::Conflict);

    // Status (without tenant, and with absent tenant) in text and JSON.
    let (code, out, _) = run_cli(&["anchor", "status", "--anchor-dir", &anchor_str])?;
    assert_eq!(code, MunioExitCode::Ok);
    assert!(out.contains("principal=anchor:isolated-cli"));

    let (code, out, _) = run_cli(&[
        "anchor",
        "status",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        tenant,
    ])?;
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
    ])?;
    assert_eq!(code, MunioExitCode::Ok);
    assert!(out.contains("\"log_present\":false"));
    assert!(out.contains("\"authenticated\":false"));
    assert!(out.contains("\"verification_mode\":\"structural_only\""));
    assert!(!out.contains("\"latest_sequence\""));

    // Inspect-log in JSON on absent tenant fails closed with ValidationError (never claims consistent).
    let (code, out, err) = run_cli(&[
        "anchor",
        "inspect-log",
        "--anchor-dir",
        &anchor_str,
        "--tenant",
        tenant,
        "-o",
        "json",
    ])?;
    assert_eq!(code, MunioExitCode::ValidationError);
    assert!(out.contains("\"status\":\"error\""));
    assert!(out.contains("\"reason\":\"tenant_log_missing\""));
    assert!(err.is_empty());

    // Standalone CLI omits `verify-log` and rejects it as an unknown anchor subcommand.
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
    ])?;
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(out.contains("\"status\":\"error\""));
    assert!(out.contains("\"reason\":\"usage_error\""));
    assert!(out.contains("unknown anchor subcommand"));
    assert!(err.is_empty());

    // With a verifier configured, verify-log MUST still fail closed when the tenant log is absent.
    let anchor_id = read_anchor_id_from_dir(&anchor_dir)?;
    let (code, out, err) = run_cli_with_verifier(
        &[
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
        ],
        anchor_id,
        Some(&DeterministicSigner),
    )?;
    assert_eq!(code, MunioExitCode::ValidationError);
    assert!(out.contains("\"status\":\"error\""));
    assert!(out.contains("does not exist"));
    assert!(err.is_empty());

    // `anchor serve` is not exposed and fails closed as an unknown subcommand in text and JSON.
    let (code, _, err) = run_cli(&["anchor", "serve", "--anchor-dir", &anchor_str])?;
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(err.contains("unknown anchor subcommand"));

    let (code, out, _) = run_cli(&["anchor", "serve", "--anchor-dir", &anchor_str, "-o", "json"])?;
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(out.contains("\"reason\":\"usage_error\""));
    assert!(out.contains("unknown anchor subcommand"));

    // Missing required flags and validation errors.
    assert_eq!(run_cli(&["anchor", "init"])?.0, MunioExitCode::UsageError);
    assert_eq!(
        run_cli(&["anchor", "init", "--anchor-dir", &anchor_str])?.0,
        MunioExitCode::UsageError
    );
    // Omitting both `--exclude-principal` and `--allow-no-excluded-principals` fails closed
    // at CLI argument parsing with UsageError (exit 2) before touching disk.
    let (code, _, err) = run_cli(&[
        "anchor",
        "init",
        "--anchor-dir",
        &anchor_str,
        "--principal",
        "anchor:ok",
        "--trust-config",
        &trust_cfg_str,
    ])?;
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(err.contains("--exclude-principal"));
    assert!(err.contains("--allow-no-excluded-principals"));
    let (code, out, _) = run_cli(&[
        "anchor",
        "init",
        "--anchor-dir",
        &anchor_str,
        "--principal",
        "anchor:ok",
        "--trust-config",
        &trust_cfg_str,
        "-o",
        "json",
    ])?;
    assert_eq!(code, MunioExitCode::UsageError);
    assert!(out.contains("\"reason\":\"usage_error\""));

    assert_eq!(
        run_cli(&[
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "INVALID UPPERCASE!",
            "--allow-no-excluded-principals",
            "--trust-config",
            &trust_cfg_str,
        ])?
        .0,
        MunioExitCode::UsageError
    );
    assert_eq!(
        run_cli(&[
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "anchor:ok",
            "--exclude-principal",
            "BAD!",
            "--trust-config",
            &trust_cfg_str,
        ])?
        .0,
        MunioExitCode::UsageError
    );
    assert_eq!(run_cli(&["anchor", "status"])?.0, MunioExitCode::UsageError);
    assert_eq!(
        run_cli(&[
            "anchor",
            "status",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            "not-a-uuid"
        ])?
        .0,
        MunioExitCode::UsageError
    );
    assert_eq!(
        run_cli_with_verifier(
            &["anchor", "verify-log", "--anchor-dir", &anchor_str],
            anchor_id,
            Some(&DeterministicSigner),
        )?
        .0,
        MunioExitCode::UsageError
    );
    assert_eq!(
        run_cli_with_verifier(
            &[
                "anchor",
                "verify-log",
                "--anchor-dir",
                &anchor_str,
                "--tenant",
                "bad-uuid",
                "--trust-config",
                &trust_cfg_str,
                "--no-rollback-check",
            ],
            anchor_id,
            Some(&DeterministicSigner),
        )?
        .0,
        MunioExitCode::UsageError
    );
    assert_eq!(run_cli(&["anchor", "serve"])?.0, MunioExitCode::UsageError);
    assert_eq!(
        run_cli(&[
            "anchor",
            "serve",
            "--anchor-dir",
            &dir.path().join("missing").to_string_lossy()
        ])?
        .0,
        MunioExitCode::UsageError
    );
    Ok(())
}

#[test]
fn rejects_corrupt_principal_binding_and_store_overlap() -> TestResult {
    let dir = HermeticTempDir::new("munio-approver-corrupt")?;

    // 1. Overlapping `.munio-store-kind` directory is refused.
    let store_dir = dir.path().join("local-store");
    create_test_restricted_dir(&store_dir)?;
    write_restricted_file(&store_dir.join(".munio-store-kind"), b"floor-store-v1\n")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov_keys = DeterministicSigner::default_governance_trust_root_keys(suite);
    let gov_root = DeterministicSigner::default_governance_trust_root_binding(suite)?;
    let cfg = ApproverPrincipalConfig::new_allowing_empty_exclusions(PrincipalId::parse(
        "anchor:isolated",
    )?)
    .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(
        1,
        DeterministicSigner::trusted_keys(suite),
    )])?
    .with_bound_trusted_governance_keys(&gov_keys)?
    .with_bound_governance_trust_root(munio_approver_app::BoundGovernanceTrustRoot::from_binding(
        &gov_root,
    ))
    .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
    .with_bound_checkpoint_policy(default_bound_checkpoint_policy()?)?;
    assert!(matches!(
        bind_anchor_principal(&store_dir, &cfg),
        Err(ApproverError::TrustAnchor(_))
    ));

    // 2. Principal file without trailing LF or with invalid principal fails closed.
    let bad_dir = dir.path().join("bad-binding");
    munio_trust_anchor::initialize_anchor_dir(&bad_dir)?;
    write_restricted_file(&bad_dir.join(APPROVER_PRINCIPAL_FILE), b"anchor:no-lf")?;
    assert!(matches!(
        read_bound_principal(&bad_dir),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));
    write_restricted_file(
        &bad_dir.join(APPROVER_PRINCIPAL_FILE),
        b"anchor:line1\nanchor:line2\n",
    )?;
    assert!(matches!(
        read_bound_principal(&bad_dir),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));
    write_restricted_file(&bad_dir.join(APPROVER_PRINCIPAL_FILE), b"INVALID!\n")?;
    assert!(matches!(
        read_bound_principal(&bad_dir),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));
    let oversized = "a".repeat(20_000);
    write_restricted_file(&bad_dir.join(APPROVER_PRINCIPAL_FILE), oversized.as_bytes())?;
    assert!(matches!(
        read_bound_principal(&bad_dir),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));
    Ok(())
}

#[test]
fn concurrent_bind_anchor_principal_never_overwrites_first_winner() -> TestResult {
    let dir = HermeticTempDir::new("munio-approver-race")?;
    let anchor_dir = dir.path().join("race-anchor");
    let threads = 4usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);

    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let trusted_keys = DeterministicSigner::trusted_keys(suite);
    let gov_keys = DeterministicSigner::default_governance_trust_root_keys(suite);
    let gov_root = DeterministicSigner::default_governance_trust_root_binding(suite)?;
    let bound_gov_root = munio_approver_app::BoundGovernanceTrustRoot::from_binding(&gov_root);
    for idx in 0..threads {
        let root = anchor_dir.clone();
        let b = Arc::clone(&barrier);
        let keys = trusted_keys.clone();
        let gov = gov_keys.clone();
        handles.push(thread::spawn(
            move || -> Result<PrincipalId, ApproverError> {
                let principal = PrincipalId::parse(&format!("anchor:racer-{idx}"))
                    .map_err(|e| ApproverError::InvalidPrincipal(e.to_string()))?;
                let cfg = ApproverPrincipalConfig::new_allowing_empty_exclusions(principal)
                    .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, keys)])?
                    .with_bound_trusted_governance_keys(&gov)?
                    .with_bound_governance_trust_root(bound_gov_root)
                    .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
                    .with_bound_checkpoint_policy(default_bound_checkpoint_policy()?)?;
                b.wait();
                bind_anchor_principal(&root, &cfg)
            },
        ));
    }

    let mut winners = Vec::new();
    for handle in handles {
        match handle.join().map_err(|_| "thread panicked")? {
            Ok(bound) => winners.push(bound),
            Err(
                ApproverError::PrincipalMismatch { .. }
                | ApproverError::TrustAnchor(munio_trust_anchor::TrustAnchorError::LockContention),
            ) => {}
            Err(other) => return Err(format!("unexpected race error: {other}").into()),
        }
    }
    assert_eq!(winners.len(), 1, "exactly one racer may win initial bind");
    assert_eq!(read_bound_principal(&anchor_dir)?, winners[0]);
    Ok(())
}

#[cfg(unix)]
#[test]
fn rejects_symlinked_principal_binding_file() -> TestResult {
    use std::os::unix::fs::symlink;

    let dir = HermeticTempDir::new("munio-approver-symlink")?;
    let outside = dir.path().join("outside.txt");
    write_restricted_file(&outside, b"anchor:symlinked\n")?;
    let anchor_dir = dir.path().join("anchor");
    munio_trust_anchor::initialize_anchor_dir(&anchor_dir)?;
    symlink(&outside, anchor_dir.join(APPROVER_PRINCIPAL_FILE))?;
    assert!(matches!(
        read_bound_principal(&anchor_dir),
        Err(ApproverError::CorruptPrincipalBinding(_))
    ));
    Ok(())
}

#[test]
fn verify_log_refuses_config_only_governance_trust_root_without_host_context() -> TestResult {
    let dir = HermeticTempDir::new("munio-approver-root-ctx")?;
    let anchor_dir = dir.path().join("anchor");
    let hw_dir = dir.path().join("highwater");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let trusted_keys = DeterministicSigner::trusted_keys(suite);
    let gov_keys: Vec<TrustedComponentKey> = suite
        .component_algorithms()
        .iter()
        .enumerate()
        .map(|(idx, &alg)| TrustedComponentKey {
            algorithm: String::from(alg),
            key_id: format!("gov-root-{idx}"),
            public_key: vec![
                0x80 + u8::try_from(idx).unwrap_or(0);
                DeterministicSigner::expected_pk_len(alg)
            ],
        })
        .collect();
    let reg =
        GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
            root_epoch: 1,
            governance_suite: suite,
            trusted_keys: gov_keys.clone(),
        }])?;
    let root_binding = reg.active_root().binding();
    let anchor_principal = PrincipalId::parse("anchor:root-ctx-1")?;
    let mgmt_principal = PrincipalId::parse("mgmt:root-ctx-1")?;
    let pcfg = ApproverPrincipalConfig::new(anchor_principal, [mgmt_principal])?
        .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, trusted_keys.clone())])?
        .with_bound_trusted_governance_keys(&gov_keys)?
        .with_bound_governance_trust_root(
            munio_approver_app::BoundGovernanceTrustRoot::from_binding(&root_binding),
        )
        .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
        .with_bound_checkpoint_policy(default_bound_checkpoint_policy()?)?;
    let hw_store = Arc::new(FileTenantHighWaterStore::create(&hw_dir)?);
    let authority_cfg = AnchorAuthorityConfig::new(suite, DeterministicSigner::signing_keys(suite))
        .with_high_water_store(hw_store)
        .with_excluded_governance_keys(gov_keys.clone())
        .with_tail_authenticator(
            AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, trusted_keys.clone())],
                Arc::new(DeterministicSigner),
            )
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1))
            .with_expected_trust_root(root_binding),
        );
    let mut host = ApproverAnchorHost::open(&anchor_dir, pcfg, authority_cfg, DeterministicSigner)?;
    let anchor_id = host.authority().anchor_id();
    let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789d1")?;
    let _ = host
        .authority_mut()
        .append_checkpoint(AnchoredFloorRecord {
            tenant_id: tenant.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 0,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x55; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        })?;
    drop(host);

    let format_keys = |keys: &[TrustedComponentKey]| -> String {
        keys.iter()
            .map(|k| {
                format!(
                    "{{\"algorithm\":\"{}\",\"key_id\":\"{}\",\"public_key_hex\":\"{}\"}}",
                    k.algorithm,
                    k.key_id,
                    DeterministicSigner::hex_encode(&k.public_key)
                )
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    let tc_json = format!(
        "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{}]}}],\"governance_keys\":[{}],\"governance_trust_root\":{{\"governance_suite\":\"{}\",\"root_epoch\":1,\"trusted_keys\":[{}]}},\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
        format_keys(&trusted_keys),
        format_keys(&gov_keys),
        suite.as_str(),
        format_keys(&gov_keys),
        suite.as_str(),
    );
    let tc_path = dir.path().join("trust-with-root.json");
    write_restricted_file(&tc_path, tc_json.as_bytes())?;
    let anchor_str = anchor_dir.to_string_lossy().into_owned();
    let tc_str = tc_path.to_string_lossy().into_owned();
    let (code, _, err) = run_cli_with_verifier(
        &[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant.as_str(),
            "--trust-config",
            &tc_str,
            "--no-rollback-check",
        ],
        anchor_id,
        Some(&DeterministicSigner),
    )?;
    assert_eq!(code, MunioExitCode::ValidationError);
    assert!(
        err.contains("trust config governance_trust_root disagrees with verification context"),
        "unexpected stderr: {err}"
    );

    // Matching host verification context expected_trust_root succeeds and emits authenticated
    // verification metadata plus the exact governance_trust_root_digest.
    let mut ok_out = Vec::new();
    let mut ok_err = Vec::new();
    let ok_args = vec![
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
    ];
    let ok_code = run_os_with_verifier(
        &ok_args,
        &DeterministicSigner,
        anchor_id,
        CryptoProfile::HybridDefenseInDepth,
        suite,
        &[EpochTrustedKeys::new(1, trusted_keys.clone())],
        default_pinned_checkpoint_policy(),
        KeySetEpochPolicy::Exact(1),
        &root_binding,
        &mut ok_out,
        &mut ok_err,
    );
    assert_eq!(ok_code, MunioExitCode::Ok);
    let ok_json = String::from_utf8(ok_out)?;
    assert!(ok_json.contains("\"authenticated\":true"));
    assert!(ok_json.contains("\"verified\":false"));
    assert!(ok_json.contains("\"rollback_checked\":false"));
    assert!(ok_json.contains("\"governance_separation_enforced\":true"));
    assert!(
        ok_json.contains("\"verification_mode\":\"authenticated_governed_without_rollback_check\"")
    );
    assert!(ok_json.contains(&format!(
        "\"pinned_governance_trust_root_digest\":\"{}\"",
        root_binding.keyset_digest().to_hex()
    )));

    // Omitting governance_trust_root from --trust-config against an anchor with enforced
    // governance separation MUST fail closed with ValidationError (`invalid_trust_config`).
    let tc_no_root_json = format!(
        "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{}]}}],\"governance_keys\":[{}],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
        format_keys(&trusted_keys),
        format_keys(&gov_keys),
        suite.as_str(),
    );
    let tc_no_root_path = dir.path().join("trust-without-root.json");
    write_restricted_file(&tc_no_root_path, tc_no_root_json.as_bytes())?;
    let tc_no_root_str = tc_no_root_path.to_string_lossy().into_owned();
    let (code, out, _) = run_cli_with_verifier(
        &[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant.as_str(),
            "--trust-config",
            &tc_no_root_str,
            "--no-rollback-check",
            "-o",
            "json",
        ],
        anchor_id,
        Some(&DeterministicSigner),
    )?;
    assert_eq!(code, MunioExitCode::ValidationError);
    assert!(out.contains("\"reason\":\"invalid_trust_config\""));
    Ok(())
}

#[test]
fn approver_binary_propagates_exit_codes() -> TestResult {
    let bin = env!("CARGO_BIN_EXE_munio-approve");

    let ok_out = std::process::Command::new(bin).arg("--version").output()?;
    assert_eq!(
        ok_out.status.code(),
        Some(i32::from(MunioExitCode::Ok.code()))
    );
    assert!(String::from_utf8_lossy(&ok_out.stdout).contains("munio-approve"));

    let err_out = std::process::Command::new(bin)
        .arg("unknown-subcommand")
        .output()?;
    assert_eq!(
        err_out.status.code(),
        Some(i32::from(MunioExitCode::UsageError.code()))
    );
    assert!(String::from_utf8_lossy(&err_out.stderr).contains("unknown command"));

    Ok(())
}

#[test]
fn trust_config_reason_dash_flags_and_hex_validation_acceptance() -> TestResult {
    let dir = HermeticTempDir::new("munio-approver-reason-dash")?;
    let anchor_dir = dir.path().join("anchor");
    let hw_dir = dir.path().join("highwater");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let trusted_keys = DeterministicSigner::trusted_keys(suite);
    let anchor_principal = PrincipalId::parse("anchor:reason-dash-1")?;
    let mgmt_principal = PrincipalId::parse("mgmt:reason-dash-1")?;
    let gov_keys = DeterministicSigner::default_governance_trust_root_keys(suite);
    let gov_root = DeterministicSigner::default_governance_trust_root_binding(suite)?;
    let pcfg = ApproverPrincipalConfig::new(anchor_principal, [mgmt_principal])?
        .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, trusted_keys.clone())])?
        .with_bound_trusted_governance_keys(&gov_keys)?
        .with_bound_governance_trust_root(
            munio_approver_app::BoundGovernanceTrustRoot::from_binding(&gov_root),
        )
        .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
        .with_bound_checkpoint_policy(default_bound_checkpoint_policy()?)?;
    let hw_store = Arc::new(FileTenantHighWaterStore::create(&hw_dir)?);
    let authority_cfg = AnchorAuthorityConfig::new(suite, DeterministicSigner::signing_keys(suite))
        .with_high_water_store(hw_store)
        .with_excluded_governance_keys(gov_keys)
        .with_tail_authenticator(
            AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, trusted_keys)],
                Arc::new(DeterministicSigner),
            )
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1))
            .with_expected_trust_root(gov_root),
        );
    let host = ApproverAnchorHost::open(&anchor_dir, pcfg, authority_cfg, DeterministicSigner)?;
    let anchor_id = host.authority().anchor_id();
    drop(host);
    let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789d2")?;

    // Invalid hex nibble in public_key_hex returns structured reason="invalid_trust_config".
    let bad_hex_tc = dir.path().join("bad-hex-trust.json");
    write_restricted_file(
        &bad_hex_tc,
        b"{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{\"key_set_epoch\":1,\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"zzzz\"}]}],\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\"}\n",
    )?;
    let anchor_str = anchor_dir.to_string_lossy().into_owned();
    let bad_hex_str = bad_hex_tc.to_string_lossy().into_owned();
    let (code, out, err) = run_cli_with_verifier(
        &[
            "anchor",
            "verify-log",
            "--output=json",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant.as_str(),
            "--trust-config",
            &bad_hex_str,
            "--no-rollback-check",
        ],
        anchor_id,
        Some(&DeterministicSigner),
    )?;
    assert_eq!(code, MunioExitCode::ValidationError);
    assert!(err.is_empty());
    assert!(
        out.contains("\"reason\":\"invalid_trust_config\""),
        "expected invalid_trust_config reason, got: {out}"
    );

    // Separate-arg flag-like value after `--anchor-dir` is rejected as UsageError, while inline
    // `--anchor-dir=-dash-dir` is accepted as an explicit path value.
    let (sep_code, _, sep_err) = run_cli_with_verifier(
        &[
            "anchor",
            "inspect-log",
            "--anchor-dir",
            "-dash-dir",
            "--tenant",
            tenant.as_str(),
        ],
        anchor_id,
        None,
    )?;
    assert_eq!(sep_code, MunioExitCode::UsageError);
    assert!(
        sep_err.contains("missing value for --anchor-dir"),
        "expected missing value error, got: {sep_err}"
    );

    let (inline_code, _, inline_err) = run_cli_with_verifier(
        &[
            "anchor",
            "inspect-log",
            "--anchor-dir=-nonexistent-dash-dir",
            "--tenant",
            tenant.as_str(),
        ],
        anchor_id,
        None,
    )?;
    assert_ne!(inline_code, MunioExitCode::UsageError);
    assert!(!inline_err.contains("missing value"));

    Ok(())
}

#[test]
fn relative_leading_dash_anchor_dir_respects_cwd_ancestor_safety() -> TestResult {
    use std::os::unix::fs::MetadataExt as _;
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_munio-approve");

    // 1. In a validated owner-only working directory, `--anchor-dir=-weird` parses as a relative
    //    path value and fails with `NotFound` (never `UsageError` / missing flag value).
    let safe_dir = HermeticTempDir::new("munio-approver-rel-safe")?;
    let safe_out = Command::new(bin)
        .current_dir(safe_dir.path())
        .args(["anchor", "status", "--anchor-dir=-weird"])
        .output()?;
    let safe_err = String::from_utf8_lossy(&safe_out.stderr);
    assert_eq!(
        safe_out.status.code(),
        Some(i32::from(MunioExitCode::NotFound.code())),
        "expected NotFound in safe cwd, got status={:?}, stderr={safe_err}",
        safe_out.status
    );
    assert!(!safe_err.contains("missing value"));

    // 2. In a working directory with a deliberately group/world-writable (`0o777`) ancestor
    //    created via `umask 000 && mkdir` (without calling `chmod`), the same relative
    //    `--anchor-dir=-weird` flag still parses as a value (never `UsageError`) and fails closed
    //    with `ValidationError` due to unsafe ancestor permissions.
    let unsafe_dir = safe_dir.path().join("world-writable-cwd");
    let mk_status = Command::new("sh")
        .args(["-c", "umask 000 && mkdir \"$1\"", "--"])
        .arg(&unsafe_dir)
        .status()?;
    assert!(
        mk_status.success(),
        "failed to create unsafe cwd fixture: {mk_status:?}"
    );
    let mode = fs::metadata(&unsafe_dir)?.mode() & 0o777;
    assert_ne!(
        mode & 0o022,
        0,
        "expected group/world-writable fixture dir, got mode {mode:#o}"
    );

    let unsafe_out = Command::new(bin)
        .current_dir(&unsafe_dir)
        .args(["anchor", "status", "--anchor-dir=-weird"])
        .output()?;
    let unsafe_err = String::from_utf8_lossy(&unsafe_out.stderr);
    assert_eq!(
        unsafe_out.status.code(),
        Some(i32::from(MunioExitCode::ValidationError.code())),
        "expected ValidationError in unsafe cwd, got status={:?}, stderr={unsafe_err}",
        unsafe_out.status
    );
    assert!(!unsafe_err.contains("missing value"));

    Ok(())
}

#[test]
fn verify_log_enforces_pinned_checkpoint_trust_and_bounded_key_set_epoch() -> TestResult {
    let dir = HermeticTempDir::new("munio-approver-ckpt-policy")?;
    let anchor_dir = dir.path().join("anchor");
    let hw_dir = dir.path().join("highwater");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let trusted_keys = DeterministicSigner::trusted_keys(suite);
    let gov_keys = DeterministicSigner::default_governance_trust_root_keys(suite);
    let gov_root = DeterministicSigner::default_governance_trust_root_binding(suite)?;
    let epoch1_signing_keys = DeterministicSigner::signing_keys_tagged(suite, "approver-e1");
    let epoch1_trusted_keys = DeterministicSigner::trusted_keys_tagged(suite, "approver-e1");
    let epoch_bindings = vec![
        EpochTrustedKeys::new(1, epoch1_trusted_keys.clone()),
        EpochTrustedKeys::new(2, trusted_keys.clone()),
    ];
    let anchor_principal = PrincipalId::parse("anchor:ckpt-policy-1")?;
    let mgmt_principal = PrincipalId::parse("mgmt:ckpt-policy-1")?;
    let pcfg = ApproverPrincipalConfig::new(anchor_principal, [mgmt_principal])?
        .with_bound_epoch_trusted_keys(&epoch_bindings)?
        .with_bound_trusted_governance_keys(&gov_keys)?
        .with_bound_governance_trust_root(
            munio_approver_app::BoundGovernanceTrustRoot::from_binding(&gov_root),
        )
        .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
        .with_bound_checkpoint_policy(BoundCheckpointPolicy::new(1, 1, 1, 2)?)?;
    let hw_store = Arc::new(FileTenantHighWaterStore::create(&hw_dir)?);
    let authority_cfg = AnchorAuthorityConfig::new(suite, DeterministicSigner::signing_keys(suite))
        .with_high_water_store(hw_store)
        .with_excluded_governance_keys(gov_keys.clone())
        .with_tail_authenticator(
            AnchorTailAuthenticator::hybrid_genesis(
                epoch_bindings.clone(),
                Arc::new(DeterministicSigner),
            )
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Range {
                min_epoch: 1,
                max_epoch: 2,
            })
            .with_expected_trust_root(gov_root),
        );
    let mut host = ApproverAnchorHost::open(&anchor_dir, pcfg, authority_cfg, DeterministicSigner)?;
    let anchor_id = host.authority().anchor_id();
    let tenant_good = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789e1")?;
    let _ = host
        .authority_mut()
        .append_checkpoint(AnchoredFloorRecord {
            tenant_id: tenant_good.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 0,
                recovery_generation: 0,
            },
            key_set_epoch: 2,
            state_digest: Sha512Digest::from_bytes([0x61; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        })?;
    drop(host);

    // Stage validly-signed logs with the same `anchor_id` for tenants carrying out-of-policy
    // `trust_root_id`, out-of-range `key_set_epoch`, and cross-epoch forgery (epoch-1 key signing
    // a record claiming `key_set_epoch == 2`).
    let staging_dir = dir.path().join("staging-anchor");
    create_test_restricted_dir(&staging_dir)?;
    create_test_restricted_dir(&staging_dir.join("tenants"))?;
    write_restricted_file(
        &staging_dir.join(".munio-anchor-kind"),
        &fs::read(anchor_dir.join(".munio-anchor-kind"))?,
    )?;
    write_restricted_file(
        &staging_dir.join(".munio-anchor-id"),
        &fs::read(anchor_dir.join(".munio-anchor-id"))?,
    )?;
    write_restricted_file(&staging_dir.join(".munio-anchor.lock"), b"")?;
    let staging_hw_store = Arc::new(FileTenantHighWaterStore::create(
        dir.path().join("staging-highwater"),
    )?);
    let staging_epoch_keys = vec![
        EpochTrustedKeys::new(2, trusted_keys.clone()),
        EpochTrustedKeys::new(9, trusted_keys.clone()),
    ];
    let staging_cfg_e2 =
        AnchorAuthorityConfig::new(suite, DeterministicSigner::signing_keys(suite))
            .with_signing_key_set_epoch(2)
            .with_high_water_store(
                Arc::clone(&staging_hw_store) as Arc<dyn munio_trust_anchor::TenantHighWaterStore>
            )
            .with_excluded_governance_keys(gov_keys.clone())
            .with_tail_authenticator(
                AnchorTailAuthenticator::hybrid_genesis(
                    staging_epoch_keys.clone(),
                    Arc::new(DeterministicSigner),
                )
                .with_key_set_epoch_policy(KeySetEpochPolicy::Range {
                    min_epoch: 1,
                    max_epoch: 10,
                }),
            );
    let mut staging_auth_e2 =
        FileAnchorAuthority::open(&staging_dir, staging_cfg_e2, DeterministicSigner)?;
    let tenant_wrong_root = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789e2")?;
    let _ = staging_auth_e2.append_checkpoint(AnchoredFloorRecord {
        tenant_id: tenant_wrong_root.clone(),
        trust_root_id: 9,
        role_id: 1,
        sequence: 1,
        floors: FloorVector {
            trust_floor: 1,
            revocation_epoch: 1,
            profile_epoch: 0,
            recovery_generation: 0,
        },
        key_set_epoch: 2,
        state_digest: Sha512Digest::from_bytes([0x62; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    })?;
    drop(staging_auth_e2);

    let staging_cfg_e9 =
        AnchorAuthorityConfig::new(suite, DeterministicSigner::signing_keys(suite))
            .with_signing_key_set_epoch(9)
            .with_high_water_store(staging_hw_store)
            .with_excluded_governance_keys(gov_keys.clone())
            .with_tail_authenticator(
                AnchorTailAuthenticator::hybrid_genesis(
                    staging_epoch_keys,
                    Arc::new(DeterministicSigner),
                )
                .with_key_set_epoch_policy(KeySetEpochPolicy::Range {
                    min_epoch: 1,
                    max_epoch: 10,
                }),
            );
    let mut staging_auth_e9 =
        FileAnchorAuthority::open(&staging_dir, staging_cfg_e9, DeterministicSigner)?;
    let tenant_wrong_epoch = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789e3")?;
    let _ = staging_auth_e9.append_checkpoint(AnchoredFloorRecord {
        tenant_id: tenant_wrong_epoch.clone(),
        trust_root_id: 1,
        role_id: 1,
        sequence: 1,
        floors: FloorVector {
            trust_floor: 1,
            revocation_epoch: 1,
            profile_epoch: 0,
            recovery_generation: 0,
        },
        key_set_epoch: 9,
        state_digest: Sha512Digest::from_bytes([0x63; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    })?;
    drop(staging_auth_e9);

    // Stage a cross-epoch forgery: retired epoch-1 signing key signs a checkpoint claiming
    // `key_set_epoch == 2`.
    let forgery_dir = dir.path().join("staging-cross-epoch");
    create_test_restricted_dir(&forgery_dir)?;
    create_test_restricted_dir(&forgery_dir.join("tenants"))?;
    write_restricted_file(
        &forgery_dir.join(".munio-anchor-kind"),
        &fs::read(anchor_dir.join(".munio-anchor-kind"))?,
    )?;
    write_restricted_file(
        &forgery_dir.join(".munio-anchor-id"),
        &fs::read(anchor_dir.join(".munio-anchor-id"))?,
    )?;
    write_restricted_file(&forgery_dir.join(".munio-anchor.lock"), b"")?;
    let forgery_hw_store = Arc::new(FileTenantHighWaterStore::create(
        dir.path().join("forgery-highwater"),
    )?);
    let forgery_cfg = AnchorAuthorityConfig::new(suite, epoch1_signing_keys)
        .with_high_water_store(forgery_hw_store)
        .with_excluded_governance_keys(gov_keys)
        .with_tail_authenticator(
            AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(2, epoch1_trusted_keys.clone())],
                Arc::new(DeterministicSigner),
            )
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(2)),
        );
    let mut forgery_auth =
        FileAnchorAuthority::open(&forgery_dir, forgery_cfg, DeterministicSigner)?;
    let tenant_cross_epoch = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789e4")?;
    let _ = forgery_auth.append_checkpoint(AnchoredFloorRecord {
        tenant_id: tenant_cross_epoch.clone(),
        trust_root_id: 1,
        role_id: 1,
        sequence: 1,
        floors: FloorVector {
            trust_floor: 1,
            revocation_epoch: 1,
            profile_epoch: 0,
            recovery_generation: 0,
        },
        key_set_epoch: 2,
        state_digest: Sha512Digest::from_bytes([0x64; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    })?;
    drop(forgery_auth);

    for src_dir in [&staging_dir, &forgery_dir] {
        for entry in fs::read_dir(src_dir.join("tenants"))? {
            let entry = entry?;
            let name = entry.file_name();
            if name.to_string_lossy().ends_with(".anchor.log") {
                let bytes = fs::read(entry.path())?;
                write_restricted_file(&anchor_dir.join("tenants").join(name), &bytes)?;
            }
        }
    }

    let tc_path = dir.path().join("trust-ckpt.json");
    let gov_pk_hex = DeterministicSigner::hex_encode(&[0x42u8; 32]);
    let tc_json = format!(
        "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{}]}},{{\"key_set_epoch\":2,\"trusted_keys\":[{}]}}],\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"gov-distinct-0\",\"public_key_hex\":\"{gov_pk_hex}\"}}],\"governance_trust_root\":{},\"key_set_epoch_max\":2,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
        DeterministicSigner::trusted_keys_json(&epoch1_trusted_keys),
        DeterministicSigner::trusted_keys_json(&trusted_keys),
        DeterministicSigner::default_governance_trust_root_json(suite),
        suite.as_str(),
    );
    write_restricted_file(&tc_path, tc_json.as_bytes())?;
    let anchor_str = anchor_dir.to_string_lossy().into_owned();
    let tc_str = tc_path.to_string_lossy().into_owned();
    let base_args = |tenant: &TenantId| -> Vec<OsString> {
        vec![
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
        ]
    };
    let build_multi_ctx = || -> Result<AnchorVerificationContext<'_>, ApproverError> {
        AnchorVerificationContext::new_with_epoch_trusted_keys(
            &DeterministicSigner,
            anchor_id,
            CryptoProfile::HybridDefenseInDepth,
            suite,
            &epoch_bindings,
            default_pinned_checkpoint_policy(),
            KeySetEpochPolicy::Range {
                min_epoch: 1,
                max_epoch: 2,
            },
            &gov_root,
        )
    };

    // 1. Matching pinned multi-epoch policy + per-epoch keys verifies tenant_good.
    let mut out = Vec::new();
    let mut err = Vec::new();
    let ok_code = run_os_with_context(
        &base_args(&tenant_good),
        Some(build_multi_ctx()?),
        &mut out,
        &mut err,
    );
    assert_eq!(
        ok_code,
        MunioExitCode::Ok,
        "out={}",
        String::from_utf8_lossy(&out)
    );

    // 1b. Incomplete per-epoch keys in verification context fails closed.
    out.clear();
    let missing_epoch_ctx_code = run_os_with_verifier(
        &base_args(&tenant_good),
        &DeterministicSigner,
        anchor_id,
        CryptoProfile::HybridDefenseInDepth,
        suite,
        &[EpochTrustedKeys::new(2, trusted_keys.clone())],
        default_pinned_checkpoint_policy(),
        KeySetEpochPolicy::Range {
            min_epoch: 1,
            max_epoch: 2,
        },
        &gov_root,
        &mut out,
        &mut err,
    );
    assert_eq!(missing_epoch_ctx_code, MunioExitCode::PolicyRefused);
    assert!(String::from_utf8_lossy(&out).contains("\"reason\":\"trust_config_key_mismatch\""));

    // 1c. Cross-epoch forgery (epoch-1 key signing a record claiming key_set_epoch=2) fails closed.
    out.clear();
    let cross_epoch_code = run_os_with_context(
        &base_args(&tenant_cross_epoch),
        Some(build_multi_ctx()?),
        &mut out,
        &mut err,
    );
    assert_eq!(cross_epoch_code, MunioExitCode::ValidationError);

    // 2. Unpinned ConsistentChainOnly or unbounded u64::MAX fails closed in run_os_with_verifier.
    out.clear();
    let unpinned_code = run_os_with_verifier(
        &base_args(&tenant_good),
        &DeterministicSigner,
        anchor_id,
        CryptoProfile::HybridDefenseInDepth,
        suite,
        &epoch_bindings,
        CheckpointTrustPolicy::ConsistentChainOnly,
        KeySetEpochPolicy::Range {
            min_epoch: 1,
            max_epoch: 2,
        },
        &gov_root,
        &mut out,
        &mut err,
    );
    assert_eq!(unpinned_code, MunioExitCode::PolicyRefused);
    assert!(String::from_utf8_lossy(&out).contains("\"reason\":\"invalid_checkpoint_policy\""));

    out.clear();
    let unbounded_code = run_os_with_verifier(
        &base_args(&tenant_good),
        &DeterministicSigner,
        anchor_id,
        CryptoProfile::HybridDefenseInDepth,
        suite,
        &epoch_bindings,
        default_pinned_checkpoint_policy(),
        KeySetEpochPolicy::Range {
            min_epoch: 0,
            max_epoch: u64::MAX,
        },
        &gov_root,
        &mut out,
        &mut err,
    );
    assert_eq!(unbounded_code, MunioExitCode::PolicyRefused);
    assert!(String::from_utf8_lossy(&out).contains("\"reason\":\"invalid_checkpoint_policy\""));

    // 3. Mismatched out-of-band profile_epoch or observed_assurance_label in context fails closed
    //    even when .munio-approver-principal and --trust-config mutually agree.
    out.clear();
    let wrong_profile_epoch_ctx = build_multi_ctx()?.with_expected_profile_epoch(1)?;
    let wrong_profile_epoch_code = run_os_with_context(
        &base_args(&tenant_good),
        Some(wrong_profile_epoch_ctx),
        &mut out,
        &mut err,
    );
    assert_eq!(wrong_profile_epoch_code, MunioExitCode::PolicyRefused);
    assert!(
        String::from_utf8_lossy(&out)
            .contains("\"reason\":\"trust_config_profile_epoch_mismatch\"")
    );

    out.clear();
    let wrong_assurance_ctx = build_multi_ctx()?
        .with_expected_observed_assurance_label(Some(AssuranceLabel::FullDiversity));
    let wrong_assurance_code = run_os_with_context(
        &base_args(&tenant_good),
        Some(wrong_assurance_ctx),
        &mut out,
        &mut err,
    );
    assert_eq!(wrong_assurance_code, MunioExitCode::PolicyRefused);
    assert!(
        String::from_utf8_lossy(&out)
            .contains("\"reason\":\"trust_config_assurance_label_mismatch\"")
    );

    // 4. Validly signed log with wrong trust_root_id or out-of-range key_set_epoch fails closed.
    out.clear();
    let wrong_root_code = run_os_with_context(
        &base_args(&tenant_wrong_root),
        Some(build_multi_ctx()?),
        &mut out,
        &mut err,
    );
    assert_eq!(wrong_root_code, MunioExitCode::ValidationError);

    out.clear();
    let wrong_epoch_code = run_os_with_context(
        &base_args(&tenant_wrong_epoch),
        Some(build_multi_ctx()?),
        &mut out,
        &mut err,
    );
    assert_eq!(wrong_epoch_code, MunioExitCode::ValidationError);

    // 5. Mismatched --trust-config checkpoint policy against persisted principal binding fails closed.
    let bad_tc_path = dir.path().join("trust-wrong-ckpt.json");
    write_restricted_file(
        &bad_tc_path,
        DeterministicSigner::trust_config_json(suite, false).as_bytes(),
    )?;
    let bad_tc_str = bad_tc_path.to_string_lossy().into_owned();
    let mut bad_tc_args = base_args(&tenant_good);
    bad_tc_args[7] = OsString::from(&bad_tc_str);
    out.clear();
    let mismatch_code =
        run_os_with_context(&bad_tc_args, Some(build_multi_ctx()?), &mut out, &mut err);
    assert_eq!(mismatch_code, MunioExitCode::PolicyRefused);
    assert!(
        String::from_utf8_lossy(&out).contains("\"reason\":\"trust_config_key_mismatch\"")
            || String::from_utf8_lossy(&out)
                .contains("\"reason\":\"trust_config_checkpoint_policy_mismatch\"")
    );

    // 6. Re-initializing the anchor directory with mismatched epoch keys or a different
    //    checkpoint policy fails with Conflict and distinct machine-readable reasons.
    let (reinit_epoch_code, reinit_epoch_out, _) = run_cli(&[
        "anchor",
        "init",
        "--anchor-dir",
        &anchor_str,
        "--principal",
        "anchor:ckpt-policy-1",
        "--exclude-principal",
        "mgmt:ckpt-policy-1",
        "--trust-config",
        &bad_tc_str,
        "-o",
        "json",
    ])?;
    assert_eq!(reinit_epoch_code, MunioExitCode::Conflict);
    assert!(reinit_epoch_out.contains("\"reason\":\"bound_epoch_anchor_keys_mismatch\""));

    let bad_ckpt_tc_path = dir.path().join("trust-wrong-ckpt-only.json");
    let bad_ckpt_tc_json = format!(
        "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":9,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{}]}},{{\"key_set_epoch\":2,\"trusted_keys\":[{}]}}],\"governance_keys\":[{{\"algorithm\":\"ed25519\",\"key_id\":\"gov-distinct-0\",\"public_key_hex\":\"{}\"}}],\"governance_trust_root\":{},\"key_set_epoch_max\":2,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
        DeterministicSigner::trusted_keys_json(&epoch1_trusted_keys),
        DeterministicSigner::trusted_keys_json(&trusted_keys),
        "42".repeat(32),
        DeterministicSigner::default_governance_trust_root_json(suite),
        suite.as_str(),
    );
    write_restricted_file(&bad_ckpt_tc_path, bad_ckpt_tc_json.as_bytes())?;
    let bad_ckpt_tc_str = bad_ckpt_tc_path.to_string_lossy().into_owned();
    let (reinit_code, reinit_out, _) = run_cli(&[
        "anchor",
        "init",
        "--anchor-dir",
        &anchor_str,
        "--principal",
        "anchor:ckpt-policy-1",
        "--exclude-principal",
        "mgmt:ckpt-policy-1",
        "--trust-config",
        &bad_ckpt_tc_str,
        "-o",
        "json",
    ])?;
    assert_eq!(reinit_code, MunioExitCode::Conflict);
    assert!(reinit_out.contains("\"reason\":\"bound_checkpoint_policy_mismatch\""));

    Ok(())
}

#[test]
fn verify_log_missing_high_water_store_maps_to_not_found() -> TestResult {
    let dir = HermeticTempDir::new("munio-approver-hw-missing")?;
    let anchor_dir = dir.path().join("anchor");
    let hw_dir = dir.path().join("highwater");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let trusted_keys = DeterministicSigner::trusted_keys(suite);
    let gov_keys = DeterministicSigner::default_governance_trust_root_keys(suite);
    let gov_root = DeterministicSigner::default_governance_trust_root_binding(suite)?;
    let pcfg = ApproverPrincipalConfig::new(
        PrincipalId::parse("anchor:hw-missing-1")?,
        [PrincipalId::parse("mgmt:hw-missing-1")?],
    )?
    .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, trusted_keys.clone())])?
    .with_bound_trusted_governance_keys(&gov_keys)?
    .with_bound_governance_trust_root(munio_approver_app::BoundGovernanceTrustRoot::from_binding(
        &gov_root,
    ))
    .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
    .with_bound_checkpoint_policy(default_bound_checkpoint_policy()?)?;
    let hw_store = Arc::new(FileTenantHighWaterStore::create(&hw_dir)?);
    let authority_cfg = AnchorAuthorityConfig::new(suite, DeterministicSigner::signing_keys(suite))
        .with_high_water_store(hw_store)
        .with_excluded_governance_keys(gov_keys)
        .with_tail_authenticator(
            AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, trusted_keys)],
                Arc::new(DeterministicSigner),
            )
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1))
            .with_expected_trust_root(gov_root),
        );
    let mut host = ApproverAnchorHost::open(&anchor_dir, pcfg, authority_cfg, DeterministicSigner)?;
    let anchor_id = host.authority().anchor_id();
    let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789f0")?;
    let _ = host
        .authority_mut()
        .append_checkpoint(AnchoredFloorRecord {
            tenant_id: tenant.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 0,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x71; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        })?;
    drop(host);

    let tc_path = dir.path().join("trust.json");
    write_restricted_file(
        &tc_path,
        DeterministicSigner::trust_config_json(suite, false).as_bytes(),
    )?;
    let missing_hw_dir = dir.path().join("does-not-exist-highwater");
    let anchor_str = anchor_dir.to_string_lossy().into_owned();
    let tc_str = tc_path.to_string_lossy().into_owned();
    let missing_hw_str = missing_hw_dir.to_string_lossy().into_owned();

    let (code_json, out_json, err_json) = run_cli_with_verifier(
        &[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant.as_str(),
            "--trust-config",
            &tc_str,
            "--high-water",
            &missing_hw_str,
            "-o",
            "json",
        ],
        anchor_id,
        Some(&DeterministicSigner),
    )?;
    assert_eq!(code_json, MunioExitCode::NotFound);
    assert!(err_json.is_empty());
    assert!(
        out_json.contains("\"reason\":\"high_water_store_not_found\""),
        "expected high_water_store_not_found, got: {out_json}"
    );

    let (code_text, _, err_text) = run_cli_with_verifier(
        &[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant.as_str(),
            "--trust-config",
            &tc_str,
            "--high-water",
            &missing_hw_str,
            "-o",
            "text",
        ],
        anchor_id,
        Some(&DeterministicSigner),
    )?;
    assert_eq!(code_text, MunioExitCode::NotFound);
    assert!(err_text.contains("high-water store directory does not exist"));

    Ok(())
}

#[test]
fn verify_log_snapshot_mode_rejects_cross_anchor_substitution() -> TestResult {
    let dir = HermeticTempDir::new("munio-approver-cross-anchor")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let trusted_keys = DeterministicSigner::trusted_keys(suite);
    let epoch_keys = vec![EpochTrustedKeys::new(1, trusted_keys)];
    let gov_keys = DeterministicSigner::default_governance_trust_root_keys(suite);
    let gov_root = DeterministicSigner::default_governance_trust_root_binding(suite)?;
    let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789f1")?;

    let open_anchor = |name: &str| -> Result<(PathBuf, AnchorId), Box<dyn std::error::Error>> {
        let anchor_dir = dir.path().join(format!("anchor-{name}"));
        let hw_dir = dir.path().join(format!("hw-{name}"));
        let pcfg = ApproverPrincipalConfig::new(
            PrincipalId::parse("anchor:shared-key-instance")?,
            [PrincipalId::parse("mgmt:shared-key-instance")?],
        )?
        .with_bound_epoch_trusted_keys(&epoch_keys)?
        .with_bound_trusted_governance_keys(&gov_keys)?
        .with_bound_governance_trust_root(
            munio_approver_app::BoundGovernanceTrustRoot::from_binding(&gov_root),
        )
        .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
        .with_bound_checkpoint_policy(default_bound_checkpoint_policy()?)?;
        let hw_store = Arc::new(FileTenantHighWaterStore::create(&hw_dir)?);
        let authority_cfg =
            AnchorAuthorityConfig::new(suite, DeterministicSigner::signing_keys(suite))
                .with_high_water_store(hw_store)
                .with_excluded_governance_keys(gov_keys.clone())
                .with_tail_authenticator(
                    AnchorTailAuthenticator::hybrid_genesis(
                        epoch_keys.clone(),
                        Arc::new(DeterministicSigner),
                    )
                    .with_checkpoint_trust_binding(1, 1)
                    .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1))
                    .with_expected_trust_root(gov_root),
                );
        let mut host =
            ApproverAnchorHost::open(&anchor_dir, pcfg, authority_cfg, DeterministicSigner)?;
        let anchor_id = host.authority().anchor_id();
        let _ = host
            .authority_mut()
            .append_checkpoint(AnchoredFloorRecord {
                tenant_id: tenant.clone(),
                trust_root_id: 1,
                role_id: 1,
                sequence: 1,
                floors: FloorVector {
                    trust_floor: 1,
                    revocation_epoch: 1,
                    profile_epoch: 0,
                    recovery_generation: 0,
                },
                key_set_epoch: 1,
                state_digest: Sha512Digest::from_bytes([0x88; 64]),
                prev_checkpoint_digest: GENESIS_PREV_DIGEST,
            })?;
        Ok((anchor_dir, anchor_id))
    };

    let (anchor_a_dir, anchor_a_id) = open_anchor("a")?;
    let (anchor_b_dir, anchor_b_id) = open_anchor("b")?;
    assert_ne!(anchor_a_id, anchor_b_id);

    let tc_path = dir.path().join("trust-shared.json");
    write_restricted_file(
        &tc_path,
        DeterministicSigner::trust_config_json(suite, false).as_bytes(),
    )?;
    let tc_str = tc_path.to_string_lossy().into_owned();
    let anchor_a_str = anchor_a_dir.to_string_lossy().into_owned();
    let anchor_b_str = anchor_b_dir.to_string_lossy().into_owned();

    // Matching expected_anchor_id succeeds in snapshot mode (`--no-rollback-check`).
    let (ok_a, _, err_a) = run_cli_with_verifier(
        &[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_a_str,
            "--tenant",
            tenant.as_str(),
            "--trust-config",
            &tc_str,
            "--no-rollback-check",
            "-o",
            "json",
        ],
        anchor_a_id,
        Some(&DeterministicSigner),
    )?;
    assert_eq!(ok_a, MunioExitCode::Ok, "stderr={err_a}");

    // Substituting anchor B while pinning anchor A's expected_anchor_id MUST fail closed even in
    // snapshot (`--no-rollback-check`) mode where no high-water store is supplied.
    let (sub_code, sub_out, sub_err) = run_cli_with_verifier(
        &[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_b_str,
            "--tenant",
            tenant.as_str(),
            "--trust-config",
            &tc_str,
            "--no-rollback-check",
            "-o",
            "json",
        ],
        anchor_a_id,
        Some(&DeterministicSigner),
    )?;
    assert_eq!(sub_code, MunioExitCode::ValidationError);
    assert!(sub_err.is_empty());
    assert!(
        sub_out.contains("\"status\":\"error\""),
        "expected structured error on cross-anchor substitution, got: {sub_out}"
    );

    // Confirm anchor B still verifies cleanly when expected_anchor_id matches anchor B.
    let (ok_b, _, err_b) = run_cli_with_verifier(
        &[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_b_str,
            "--tenant",
            tenant.as_str(),
            "--trust-config",
            &tc_str,
            "--no-rollback-check",
            "-o",
            "json",
        ],
        anchor_b_id,
        Some(&DeterministicSigner),
    )?;
    assert_eq!(ok_b, MunioExitCode::Ok, "stderr={err_b}");

    Ok(())
}

#[cfg(all(unix, feature = "bootstrap-empty-governance"))]
#[test]
fn verify_log_distinguishes_governed_and_bootstrap_postures_and_rollback_modes() -> TestResult {
    let dir = HermeticTempDir::new("munio-approver-posture-matrix")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let trusted_keys = DeterministicSigner::trusted_keys(suite);
    let gov_keys = DeterministicSigner::default_governance_trust_root_keys(suite);
    let root_binding = DeterministicSigner::default_governance_trust_root_binding(suite)?;
    let bound_root = munio_approver_app::BoundGovernanceTrustRoot::from_binding(&root_binding);
    let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789f2")?;

    // Create a bootstrap anchor WITHOUT a governance trust root AND a bootstrap anchor WITH an
    // explicitly bound governance trust root (proving trust-root presence never masks bootstrap
    // posture).
    let boot_dir = dir.path().join("boot-anchor");
    let boot_hw_dir = dir.path().join("boot-hw");
    let boot_hw_store = Arc::new(FileTenantHighWaterStore::create(&boot_hw_dir)?);
    let boot_pcfg = ApproverPrincipalConfig::new(
        PrincipalId::parse("anchor:boot-matrix-1")?,
        [PrincipalId::parse("mgmt:boot-matrix-1")?],
    )?
    .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, trusted_keys.clone())])?
    .with_bootstrap_allow_empty_governance_keys()
    .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
    .with_bound_checkpoint_policy(default_bound_checkpoint_policy()?)?;
    let boot_auth_cfg = AnchorAuthorityConfig::new(suite, DeterministicSigner::signing_keys(suite))
        .with_high_water_store(boot_hw_store)
        .with_bootstrap_empty_governance_keys()
        .with_tail_authenticator(
            AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, trusted_keys.clone())],
                Arc::new(DeterministicSigner),
            )
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
        );
    let mut boot_host =
        ApproverAnchorHost::open(&boot_dir, boot_pcfg, boot_auth_cfg, DeterministicSigner)?;
    let boot_anchor_id = boot_host.authority().anchor_id();
    let _ = boot_host
        .authority_mut()
        .append_checkpoint(AnchoredFloorRecord {
            tenant_id: tenant.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 0,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x61; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        })?;
    drop(boot_host);

    let boot_tc_path = dir.path().join("boot-trust.json");
    let boot_tc_json = format!(
        "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{}]}}],\"governance_keys\":[],\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
        DeterministicSigner::trusted_keys_json(&trusted_keys),
        suite.as_str(),
    );
    write_restricted_file(&boot_tc_path, boot_tc_json.as_bytes())?;
    let boot_dir_str = boot_dir.to_string_lossy().into_owned();
    let boot_hw_str = boot_hw_dir.to_string_lossy().into_owned();
    let boot_tc_str = boot_tc_path.to_string_lossy().into_owned();

    for (mode_args, expected_mode, expected_rollback) in [
        (
            vec!["--high-water", boot_hw_str.as_str()],
            "authenticated_bootstrap_rollback_checked",
            true,
        ),
        (
            vec!["--no-rollback-check"],
            "authenticated_bootstrap_without_rollback_check",
            false,
        ),
    ] {
        for fmt in ["text", "json"] {
            let ctx =
                AnchorVerificationContext::new_with_epoch_trusted_keys_bootstrap_without_trust_root(
                    &DeterministicSigner,
                    boot_anchor_id,
                    CryptoProfile::HybridDefenseInDepth,
                    suite,
                    &[EpochTrustedKeys::new(1, trusted_keys.clone())],
                    default_pinned_checkpoint_policy(),
                    KeySetEpochPolicy::Exact(1),
                )?;
            let mut args = vec![
                OsString::from("anchor"),
                OsString::from("verify-log"),
                OsString::from("--anchor-dir"),
                OsString::from(&boot_dir_str),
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
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run_os_with_context(&args, Some(ctx), &mut out, &mut err);
            assert_eq!(
                code,
                MunioExitCode::Ok,
                "out={} err={}",
                String::from_utf8_lossy(&out),
                String::from_utf8_lossy(&err)
            );
            let rendered = String::from_utf8(out)?;
            assert!(!rendered.contains("pinned_governance_trust_root_digest"));
            if fmt == "text" {
                assert!(rendered.contains("governance_separation_enforced=false"));
                assert!(rendered.contains(&format!("verification_mode={expected_mode}")));
            } else {
                assert!(rendered.contains(&format!("\"verified\":{expected_rollback}")));
                assert!(rendered.contains("\"governance_separation_enforced\":false"));
                assert!(rendered.contains(&format!("\"verification_mode\":\"{expected_mode}\"")));
                assert!(rendered.contains(&format!("\"rollback_checked\":{expected_rollback}")));
            }
        }
    }

    // Bootstrap anchor with an explicitly bound governance trust root still emits
    // governance_separation_enforced=false and authenticated_bootstrap_* alongside the digest.
    let rooted_boot_dir = dir.path().join("boot-rooted-anchor");
    let rooted_boot_hw_dir = dir.path().join("boot-rooted-hw");
    let rooted_boot_hw_store = Arc::new(FileTenantHighWaterStore::create(&rooted_boot_hw_dir)?);
    let rooted_boot_pcfg = ApproverPrincipalConfig::new(
        PrincipalId::parse("anchor:boot-rooted-matrix-1")?,
        [PrincipalId::parse("mgmt:boot-rooted-matrix-1")?],
    )?
    .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, trusted_keys.clone())])?
    .with_bound_trusted_governance_keys(&gov_keys)?
    .with_bootstrap_allow_empty_governance_keys()
    .with_bound_governance_trust_root(bound_root)
    .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
    .with_bound_checkpoint_policy(default_bound_checkpoint_policy()?)?;
    let rooted_boot_auth_cfg =
        AnchorAuthorityConfig::new(suite, DeterministicSigner::signing_keys(suite))
            .with_high_water_store(rooted_boot_hw_store)
            .with_excluded_governance_keys(gov_keys)
            .with_bootstrap_empty_governance_keys()
            .with_tail_authenticator(
                AnchorTailAuthenticator::hybrid_genesis(
                    vec![EpochTrustedKeys::new(1, trusted_keys.clone())],
                    Arc::new(DeterministicSigner),
                )
                .with_expected_trust_root(root_binding)
                .with_checkpoint_trust_binding(1, 1)
                .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
            );
    let mut rooted_boot_host = ApproverAnchorHost::open(
        &rooted_boot_dir,
        rooted_boot_pcfg,
        rooted_boot_auth_cfg,
        DeterministicSigner,
    )?;
    let rooted_boot_anchor_id = rooted_boot_host.authority().anchor_id();
    let _ = rooted_boot_host
        .authority_mut()
        .append_checkpoint(AnchoredFloorRecord {
            tenant_id: tenant.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 0,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x62; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        })?;
    drop(rooted_boot_host);

    let rooted_tc_path = dir.path().join("boot-rooted-trust.json");
    let rooted_tc_json = format!(
        "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{}]}}],\"governance_keys\":[],\"governance_trust_root\":{},\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
        DeterministicSigner::trusted_keys_json(&trusted_keys),
        DeterministicSigner::default_governance_trust_root_json(suite),
        suite.as_str(),
    );
    write_restricted_file(&rooted_tc_path, rooted_tc_json.as_bytes())?;
    let rooted_dir_str = rooted_boot_dir.to_string_lossy().into_owned();
    let rooted_hw_str = rooted_boot_hw_dir.to_string_lossy().into_owned();
    let rooted_tc_str = rooted_tc_path.to_string_lossy().into_owned();
    let expected_digest = root_binding.keyset_digest().to_hex();

    for fmt in ["text", "json"] {
        let (code, out, err) = run_cli_with_verifier(
            &[
                "anchor",
                "verify-log",
                "--anchor-dir",
                &rooted_dir_str,
                "--tenant",
                tenant.as_str(),
                "--trust-config",
                &rooted_tc_str,
                "--high-water",
                &rooted_hw_str,
                "-o",
                fmt,
            ],
            rooted_boot_anchor_id,
            Some(&DeterministicSigner),
        )?;
        assert_eq!(code, MunioExitCode::Ok, "out={out} err={err}");
        if fmt == "text" {
            assert!(out.contains("governance_separation_enforced=false"));
            assert!(out.contains("verification_mode=authenticated_bootstrap_rollback_checked"));
            assert!(out.contains(&format!(
                "pinned_governance_trust_root_digest={expected_digest}"
            )));
        } else {
            assert!(out.contains("\"verified\":true"));
            assert!(out.contains("\"governance_separation_enforced\":false"));
            assert!(
                out.contains("\"verification_mode\":\"authenticated_bootstrap_rollback_checked\"")
            );
            assert!(out.contains("\"rollback_checked\":true"));
            assert!(out.contains(&format!(
                "\"pinned_governance_trust_root_digest\":\"{expected_digest}\""
            )));
        }
    }

    Ok(())
}

struct AcceptanceResetAuditSink {
    heads: Mutex<BTreeMap<HighWaterStoreId, HighWaterResetAuditHead>>,
}

impl AcceptanceResetAuditSink {
    fn new() -> Self {
        Self {
            heads: Mutex::new(BTreeMap::new()),
        }
    }

    fn head(
        &self,
        store_id: HighWaterStoreId,
    ) -> Result<Option<HighWaterResetAuditHead>, TrustAnchorError> {
        self.latest_head(store_id)
    }
}

impl HighWaterResetAuditSink for AcceptanceResetAuditSink {
    fn latest_head(
        &self,
        store_id: HighWaterStoreId,
    ) -> Result<Option<HighWaterResetAuditHead>, TrustAnchorError> {
        let guard = self.heads.lock().map_err(|_| {
            TrustAnchorError::CorruptLog("acceptance reset audit sink lock poisoned")
        })?;
        Ok(guard.get(&store_id).copied())
    }

    fn record_reset_audit(
        &self,
        record: &HighWaterResetAuditRecord,
    ) -> Result<(), TrustAnchorError> {
        let mut guard = self.heads.lock().map_err(|_| {
            TrustAnchorError::CorruptLog("acceptance reset audit sink lock poisoned")
        })?;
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

#[test]
fn reconcile_pending_highwater_manual_reset_binds_hash_chained_audit_and_operator_principal()
-> TestResult {
    let dir = HermeticTempDir::new("munio-approver-reset-audit-acc")?;
    let anchor_dir = dir.path().join("anchor");
    let hw_dir = dir.path().join("highwater");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let trusted_keys = DeterministicSigner::trusted_keys(suite);
    let gov_keys = DeterministicSigner::default_governance_trust_root_keys(suite);
    let root_binding = DeterministicSigner::default_governance_trust_root_binding(suite)?;
    let bound_root = BoundGovernanceTrustRoot::from_binding(&root_binding);

    let tenant_committed = TenantId::parse("0196f800-0001-7000-8000-000000000001")?;
    let tenant_reset_1 = TenantId::parse("0196f800-0001-7000-8000-000000000002")?;
    let tenant_reset_2 = TenantId::parse("0196f800-0001-7000-8000-000000000003")?;

    let hw_store = Arc::new(FileTenantHighWaterStore::create(&hw_dir)?);
    let store_id = hw_store.store_id();
    let authority_principal = PrincipalId::parse("anchor:reset-acc-authority")?;
    let pcfg = ApproverPrincipalConfig::new(
        authority_principal.clone(),
        [PrincipalId::parse("mgmt:reset-acc-server")?],
    )?
    .with_bound_epoch_trusted_keys(&[EpochTrustedKeys::new(1, trusted_keys.clone())])?
    .with_bound_trusted_governance_keys(&gov_keys)?
    .with_bound_governance_trust_root(bound_root)
    .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite)
    .with_bound_checkpoint_policy(default_bound_checkpoint_policy()?)?;
    let auth_cfg = AnchorAuthorityConfig::new(suite, DeterministicSigner::signing_keys(suite))
        .with_high_water_store(hw_store)
        .with_excluded_governance_keys(gov_keys)
        .with_tail_authenticator(
            AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, trusted_keys.clone())],
                Arc::new(DeterministicSigner),
            )
            .with_expected_trust_root(root_binding)
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
        );
    let mut host = ApproverAnchorHost::open(&anchor_dir, pcfg, auth_cfg, DeterministicSigner)?;
    let anchor_id = host.authority().anchor_id();
    let _ = host
        .authority_mut()
        .append_checkpoint(AnchoredFloorRecord {
            tenant_id: tenant_committed.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 0,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x71; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        })?;
    drop(host);

    // Seed two pending uncommitted registrations for manual reset.
    write_restricted_file(
        &hw_dir.join(".munio-highwater-pending"),
        format!("{}\n{}\n", tenant_reset_1.as_str(), tenant_reset_2.as_str()).as_bytes(),
    )?;

    let tc_path = dir.path().join("trust.json");
    let tc_json = format!(
        "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{}]}}],\"governance_keys\":[{}],\"governance_trust_root\":{},\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
        DeterministicSigner::trusted_keys_json(&trusted_keys),
        DeterministicSigner::trusted_keys_json(
            &DeterministicSigner::default_governance_trust_root_keys(suite)
        ),
        DeterministicSigner::default_governance_trust_root_json(suite),
        suite.as_str(),
    );
    write_restricted_file(&tc_path, tc_json.as_bytes())?;

    let anchor_str = anchor_dir.to_string_lossy().into_owned();
    let hw_str = hw_dir.to_string_lossy().into_owned();
    let tc_str = tc_path.to_string_lossy().into_owned();
    let bound_keys: Vec<BoundAnchorKey> = trusted_keys
        .iter()
        .map(BoundAnchorKey::from_trusted_key)
        .collect::<Result<_, _>>()?;
    let base_ctx = AnchorVerificationContext::new(
        &DeterministicSigner,
        anchor_id,
        CryptoProfile::HybridDefenseInDepth,
        suite,
        [(1, bound_keys)],
        default_pinned_checkpoint_policy(),
        KeySetEpochPolicy::Exact(1),
        &root_binding,
    )?;

    let run_with_ctx =
        |args: &[&str], ctx: &AnchorVerificationContext<'_>| -> (MunioExitCode, String, String) {
            let owned: Vec<OsString> = args.iter().map(OsString::from).collect();
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let code = run_os_with_context(&owned, Some(ctx.clone()), &mut stdout, &mut stderr);
            (
                code,
                String::from_utf8_lossy(&stdout).into_owned(),
                String::from_utf8_lossy(&stderr).into_owned(),
            )
        };

    // 1. Manual reset without an external reset-audit sink fails closed with PolicyRefused.
    let (code, _, err) = run_with_ctx(
        &[
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant_reset_1.as_str(),
            "--trust-config",
            &tc_str,
            "--high-water",
            &hw_str,
            "--abandon-uncommitted-manual-reset",
            "--authorization-ref",
            "CHG-2026-0001",
            "--operator-principal",
            "ops:charlie-sre",
        ],
        &base_ctx,
    );
    assert_eq!(code, MunioExitCode::PolicyRefused, "err={err}");
    assert!(
        err.contains("manual trust reset requires an independently protected reset_audit_sink"),
        "err={err}"
    );

    // 2. Manual reset #1 (text) and #2 (JSON) with an external reset-audit sink commit a
    //    hash-chained audit log capturing both authority_principal and operator_principal.
    let sink = Arc::new(AcceptanceResetAuditSink::new());
    let ctx_with_sink = base_ctx
        .clone()
        .with_reset_audit_sink(Arc::clone(&sink) as Arc<dyn HighWaterResetAuditSink>);

    let (code, out1, err1) = run_with_ctx(
        &[
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant_reset_1.as_str(),
            "--trust-config",
            &tc_str,
            "--high-water",
            &hw_str,
            "--abandon-uncommitted-manual-reset",
            "--authorization-ref",
            "CHG-2026-0001",
            "--operator-principal",
            "ops:charlie-sre",
        ],
        &ctx_with_sink,
    );
    assert_eq!(code, MunioExitCode::Ok, "out={out1} err={err1}");
    assert!(out1.contains("reset_audit_sequence=1"), "out={out1}");
    let head1 = sink.head(store_id)?.ok_or("expected external head 1")?;
    assert_eq!(head1.sequence, 1);
    assert!(
        out1.contains(&format!(
            "reset_audit_record_sha512={}",
            head1.record_sha512.to_hex()
        )),
        "out={out1}"
    );

    let (code, out2, err2) = run_with_ctx(
        &[
            "anchor",
            "reconcile-pending-highwater",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant_reset_2.as_str(),
            "--trust-config",
            &tc_str,
            "--high-water",
            &hw_str,
            "--abandon-uncommitted-manual-reset",
            "--authorization-ref",
            "CHG-2026-0002",
            "--operator-principal",
            "ops:dana-secops",
            "-o",
            "json",
        ],
        &ctx_with_sink,
    );
    assert_eq!(code, MunioExitCode::Ok, "out={out2} err={err2}");
    let head2 = sink.head(store_id)?.ok_or("expected external head 2")?;
    assert_eq!(head2.sequence, 2);
    assert!(out2.contains("\"reset_audit_sequence\":2"), "out={out2}");
    assert!(
        out2.contains(&format!(
            "\"reset_audit_record_sha512\":\"{}\"",
            head2.record_sha512.to_hex()
        )),
        "out={out2}"
    );

    let raw_audit = fs::read_to_string(hw_dir.join(HIGH_WATER_RESET_AUDIT_FILE))?;
    let lines: Vec<&str> = raw_audit.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("\"authority_principal\":\"anchor:reset-acc-authority\""));
    assert!(lines[0].contains("\"operator_principal\":\"ops:charlie-sre\""));
    assert!(lines[0].contains(&format!(
        "\"prev_record_sha512\":\"{}\"",
        GENESIS_PREV_DIGEST.to_hex()
    )));
    assert!(lines[0].contains("\"sequence\":1"));
    assert!(lines[1].contains("\"authority_principal\":\"anchor:reset-acc-authority\""));
    assert!(lines[1].contains("\"operator_principal\":\"ops:dana-secops\""));
    assert!(lines[1].contains(&format!(
        "\"prev_record_sha512\":\"{}\"",
        head1.record_sha512.to_hex()
    )));
    assert!(lines[1].contains("\"sequence\":2"));

    // 3. verify-log --high-water with the bound sink succeeds while intact, and fails closed if
    //    the audit file is truncated or deleted.
    let (code, v_out, v_err) = run_with_ctx(
        &[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant_committed.as_str(),
            "--trust-config",
            &tc_str,
            "--high-water",
            &hw_str,
            "-o",
            "json",
        ],
        &ctx_with_sink,
    );
    assert_eq!(code, MunioExitCode::Ok, "out={v_out} err={v_err}");
    assert!(v_out.contains("\"verified\":true"));

    // Truncate to line 1 -> external sink detects tail truncation.
    write_restricted_file(
        &hw_dir.join(HIGH_WATER_RESET_AUDIT_FILE),
        format!("{}\n", lines[0]).as_bytes(),
    )?;
    let (code, _, trunc_err) = run_with_ctx(
        &[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant_committed.as_str(),
            "--trust-config",
            &tc_str,
            "--high-water",
            &hw_str,
        ],
        &ctx_with_sink,
    );
    assert_eq!(code, MunioExitCode::ValidationError, "err={trunc_err}");

    // Delete completely -> external sink detects deleted audit log.
    fs::remove_file(hw_dir.join(HIGH_WATER_RESET_AUDIT_FILE))?;
    let (code, _, del_err) = run_with_ctx(
        &[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            tenant_committed.as_str(),
            "--trust-config",
            &tc_str,
            "--high-water",
            &hw_str,
        ],
        &ctx_with_sink,
    );
    assert_eq!(code, MunioExitCode::ValidationError, "err={del_err}");

    Ok(())
}

#[test]
fn anchor_commands_reject_nil_and_malformed_tenant_before_filesystem_access() -> TestResult {
    let dir = HermeticTempDir::new("munio-approver-nil-tenant-flag")?;
    let existing_anchor = dir.path().join("existing-anchor");
    let missing_anchor = dir.path().join("missing-anchor");
    let missing_hw = dir.path().join("missing-highwater");
    let missing_tc = dir.path().join("missing-trust-config.json");
    let existing_tc = dir.path().join("trust-config.json");

    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let trusted_keys = DeterministicSigner::trusted_keys(suite);
    let root_binding = DeterministicSigner::default_governance_trust_root_binding(suite)?;
    let tc_json = format!(
        "{{\"checkpoint_role_id\":1,\"checkpoint_trust_root_id\":1,\"epoch_trusted_keys\":[{{\"key_set_epoch\":1,\"trusted_keys\":[{}]}}],\"governance_keys\":[{}],\"governance_trust_root\":{},\"key_set_epoch_max\":1,\"key_set_epoch_min\":1,\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\"}}\n",
        DeterministicSigner::trusted_keys_json(&trusted_keys),
        DeterministicSigner::trusted_keys_json(
            &DeterministicSigner::default_governance_trust_root_keys(suite)
        ),
        DeterministicSigner::default_governance_trust_root_json(suite),
        suite.as_str(),
    );
    write_restricted_file(&existing_tc, tc_json.as_bytes())?;

    let existing_anchor_str = existing_anchor.to_string_lossy().into_owned();
    let missing_anchor_str = missing_anchor.to_string_lossy().into_owned();
    let missing_hw_str = missing_hw.to_string_lossy().into_owned();
    let existing_tc_str = existing_tc.to_string_lossy().into_owned();
    let missing_tc_str = missing_tc.to_string_lossy().into_owned();

    // Initialize a real anchor directory for the existing-directory control case.
    let (code, out, err) = run_cli(&[
        "anchor",
        "init",
        "--anchor-dir",
        &existing_anchor_str,
        "--principal",
        "anchor:nil-tenant-authority",
        "--exclude-principal",
        "ops:backup-admin",
        "--trust-config",
        &existing_tc_str,
    ])?;
    assert_eq!(code, MunioExitCode::Ok, "out={out} err={err}");

    let bound_keys: Vec<BoundAnchorKey> = trusted_keys
        .iter()
        .map(BoundAnchorKey::from_trusted_key)
        .collect::<Result<_, _>>()?;
    let anchor_id = AnchorId::from_bytes([0x5a; 32])?;
    let ctx = AnchorVerificationContext::new(
        &DeterministicSigner,
        anchor_id,
        CryptoProfile::HybridDefenseInDepth,
        suite,
        [(1, bound_keys)],
        default_pinned_checkpoint_policy(),
        KeySetEpochPolicy::Exact(1),
        &root_binding,
    )?;
    let run_with_ctx = |args: &[&str]| -> (MunioExitCode, String, String) {
        let owned: Vec<OsString> = args.iter().map(OsString::from).collect();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_os_with_context(&owned, Some(ctx.clone()), &mut stdout, &mut stderr);
        (
            code,
            String::from_utf8_lossy(&stdout).into_owned(),
            String::from_utf8_lossy(&stderr).into_owned(),
        )
    };

    let nil_tenant = TenantId::nil();
    let nil_str = nil_tenant.as_str();
    let valid_tenant = "0196f900-0001-7000-8000-000000000001";
    let digest_hex = "11".repeat(64);

    // Every handler must reject the nil UUID and malformed UUIDs with UsageError/invalid_tenant
    // before touching the filesystem (both when anchor_dir exists and when it is missing).
    for (label, anchor_arg, tc_arg) in [
        (
            "existing_anchor",
            existing_anchor_str.as_str(),
            existing_tc_str.as_str(),
        ),
        (
            "missing_anchor",
            missing_anchor_str.as_str(),
            missing_tc_str.as_str(),
        ),
    ] {
        for (kind, tenant_arg) in [("nil", nil_str), ("malformed", "not-a-uuid")] {
            let cases: [(&str, Vec<&str>); 4] = [
                (
                    "status",
                    vec![
                        "anchor",
                        "status",
                        "--anchor-dir",
                        anchor_arg,
                        "--tenant",
                        tenant_arg,
                        "-o",
                        "json",
                    ],
                ),
                (
                    "inspect-log",
                    vec![
                        "anchor",
                        "inspect-log",
                        "--anchor-dir",
                        anchor_arg,
                        "--tenant",
                        tenant_arg,
                        "-o",
                        "json",
                    ],
                ),
                (
                    "verify-log",
                    vec![
                        "anchor",
                        "verify-log",
                        "--anchor-dir",
                        anchor_arg,
                        "--tenant",
                        tenant_arg,
                        "--trust-config",
                        tc_arg,
                        "--no-rollback-check",
                        "-o",
                        "json",
                    ],
                ),
                (
                    "reconcile-pending-highwater",
                    vec![
                        "anchor",
                        "reconcile-pending-highwater",
                        "--anchor-dir",
                        anchor_arg,
                        "--tenant",
                        tenant_arg,
                        "--high-water",
                        &missing_hw_str,
                        "--trust-config",
                        tc_arg,
                        "--trusted-sequence",
                        "1",
                        "--trusted-digest",
                        &digest_hex,
                        "-o",
                        "json",
                    ],
                ),
            ];

            for (cmd, args) in &cases {
                let (code, out, err) = run_with_ctx(args);
                assert_eq!(
                    code,
                    MunioExitCode::UsageError,
                    "cmd={cmd} label={label} kind={kind} out={out} err={err}"
                );
                assert!(
                    out.contains("\"reason\":\"invalid_tenant\""),
                    "cmd={cmd} label={label} kind={kind} out={out} err={err}"
                );
                assert!(
                    !out.contains("anchor_not_found"),
                    "cmd={cmd} label={label} kind={kind} must not touch filesystem: out={out}"
                );
            }
        }
    }

    // Control: a valid non-nil UUID proceeds to filesystem access and reports anchor_not_found
    // when the anchor directory is missing on all four handlers.
    let valid_missing_cases: [(&str, Vec<&str>); 4] = [
        (
            "status",
            vec![
                "anchor",
                "status",
                "--anchor-dir",
                &missing_anchor_str,
                "--tenant",
                valid_tenant,
                "-o",
                "json",
            ],
        ),
        (
            "inspect-log",
            vec![
                "anchor",
                "inspect-log",
                "--anchor-dir",
                &missing_anchor_str,
                "--tenant",
                valid_tenant,
                "-o",
                "json",
            ],
        ),
        (
            "verify-log",
            vec![
                "anchor",
                "verify-log",
                "--anchor-dir",
                &missing_anchor_str,
                "--tenant",
                valid_tenant,
                "--trust-config",
                &missing_tc_str,
                "--no-rollback-check",
                "-o",
                "json",
            ],
        ),
        (
            "reconcile-pending-highwater",
            vec![
                "anchor",
                "reconcile-pending-highwater",
                "--anchor-dir",
                &missing_anchor_str,
                "--tenant",
                valid_tenant,
                "--high-water",
                &missing_hw_str,
                "--trust-config",
                &missing_tc_str,
                "--trusted-sequence",
                "1",
                "--trusted-digest",
                &digest_hex,
                "-o",
                "json",
            ],
        ),
    ];
    for (cmd, args) in &valid_missing_cases {
        let (code, out, err) = run_with_ctx(args);
        assert_eq!(
            code,
            MunioExitCode::NotFound,
            "valid tenant on missing anchor should reach filesystem: cmd={cmd} out={out} err={err}"
        );
        assert!(
            out.contains("\"reason\":\"anchor_not_found\""),
            "cmd={cmd} out={out} err={err}"
        );
    }

    // Control: valid non-nil UUID on existing anchor succeeds on status.
    let (code, out, err) = run_with_ctx(&[
        "anchor",
        "status",
        "--anchor-dir",
        &existing_anchor_str,
        "--tenant",
        valid_tenant,
        "-o",
        "json",
    ]);
    assert_eq!(code, MunioExitCode::Ok, "out={out} err={err}");
    assert!(out.contains("\"log_present\":false"), "out={out}");

    Ok(())
}

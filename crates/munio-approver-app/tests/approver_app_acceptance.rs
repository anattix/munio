//! Acceptance tests for `munio-approver-app` (`anchor_authority_principal` and CLI isolation).

#![cfg(unix)]

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use munio_approver_app::{
    APPROVER_PRINCIPAL_FILE, ApproverAnchorHost, ApproverError, ApproverPrincipalConfig,
    REASON_SIGNATURE_VERIFIER_UNAVAILABLE, REASON_SIGNING_PROVIDER_UNAVAILABLE,
    bind_anchor_principal, read_bound_principal, read_bound_principal_policy, run_os_with_verifier,
    run_with_io,
};
use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::{MunioExitCode, PrincipalId, TenantId};
use munio_crypto::digest::try_sha512_parts;
use munio_crypto::registry::{CryptoProfile, SignatureSuite};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::{
    GovernanceTrustRootEntry, GovernanceTrustRootRegister, TrustedComponentKey,
};
use munio_custody::secret::SecretVec;
use munio_custody::sign::{CustodySignError, SignatureSigner, SigningComponentKey};
use munio_kernel::trust::FloorVector;
use munio_trust_anchor::{
    AnchorAuthorityConfig, AnchorTailAuthenticator, AnchoredFloorRecord, FileTenantHighWaterStore,
    GENESIS_PREV_DIGEST,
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
        format!(
            "{{\"governance_keys\":[{gov}],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\",\"trusted_keys\":[{}]}}\n",
            suite.as_str(),
            trusted.join(",")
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
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run_with_io(&owned, &mut stdout, &mut stderr);
    Ok((code, String::from_utf8(stdout)?, String::from_utf8(stderr)?))
}

fn run_cli_with_verifier(
    args: &[&str],
    verifier: Option<&dyn SignatureVerifier>,
) -> Result<(MunioExitCode, String, String), std::string::FromUtf8Error> {
    let owned: Vec<OsString> = args.iter().map(OsString::from).collect();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run_os_with_verifier(&owned, verifier, &mut stdout, &mut stderr);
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
    let pcfg = ApproverPrincipalConfig::new(
        anchor_principal.clone(),
        [mgmt_principal.clone(), repo_principal.clone()],
    )?
    .with_bound_trusted_keys(&trusted_keys)?
    .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite);
    let hw_dir = dir.path().join("highwater-isolated");
    let hw_store = Arc::new(FileTenantHighWaterStore::create(&hw_dir)?);
    let authority_cfg = AnchorAuthorityConfig::new(suite, DeterministicSigner::signing_keys(suite))
        .with_high_water_store(hw_store)
        .with_excluded_governance_keys(vec![TrustedComponentKey {
            algorithm: String::from("ed25519"),
            key_id: String::from("gov-distinct-0"),
            public_key: vec![0x42u8; 32],
        }])
        .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
            trusted_keys.clone(),
            Arc::new(DeterministicSigner),
        ));
    let mut host = ApproverAnchorHost::open(&anchor_dir, pcfg, authority_cfg, DeterministicSigner)?;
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
        .with_bound_trusted_keys(&trusted_keys)?
        .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite);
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

    let trust_cfg_path = dir.path().join("trust.json");
    write_restricted_file(
        &trust_cfg_path,
        DeterministicSigner::trust_config_json(suite, false).as_bytes(),
    )?;
    let trust_cfg_str = trust_cfg_path.to_string_lossy().into_owned();

    // Without a signature verifier backend, verify-log MUST fail closed (never claim verified).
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
    assert_eq!(code, MunioExitCode::CryptoProfileUnavailable);
    assert!(err.contains(REASON_SIGNATURE_VERIFIER_UNAVAILABLE));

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
        Some(&DeterministicSigner),
    )?;
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains("verified (no rollback check) principal=anchor:independent-approver-1"));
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
        Some(&DeterministicSigner),
    )?;
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains("\"verified\":true"));
    assert!(out.contains("\"rollback_checked\":false"));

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
        Some(&DeterministicSigner),
    )?;
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains("\"verified\":true"));
    assert!(out.contains("\"rollback_checked\":true"));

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
        Some(&DeterministicSigner),
    )?;
    assert_eq!(code, MunioExitCode::PolicyRefused);
    assert!(out.contains("\"reason\":\"trust_config_key_mismatch\""));

    // Overlapping governance key in trust config fails closed.
    let overlap_cfg_path = dir.path().join("trust-overlap.json");
    write_restricted_file(
        &overlap_cfg_path,
        DeterministicSigner::trust_config_json(suite, true).as_bytes(),
    )?;
    let overlap_cfg_str = overlap_cfg_path.to_string_lossy().into_owned();
    let (code, _, _) = run_cli_with_verifier(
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
        ],
        Some(&DeterministicSigner),
    )?;
    assert_eq!(code, MunioExitCode::ValidationError);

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

    let (code, out, _) = run_cli(&["version"])?;
    assert_eq!(code, MunioExitCode::Ok);
    assert!(out.starts_with("munio-approve "));

    let (code, out, _) = run_cli(&["version", "-o", "json"])?;
    assert_eq!(code, MunioExitCode::Ok);
    assert!(out.contains("\"binary\":\"munio-approve\""));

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

    // Verify-log fails closed without a verifier backend even on an absent tenant.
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
    assert_eq!(code, MunioExitCode::CryptoProfileUnavailable);
    assert!(out.contains("\"status\":\"error\""));
    assert!(out.contains(REASON_SIGNATURE_VERIFIER_UNAVAILABLE));
    assert!(err.is_empty());

    // With a verifier configured, verify-log MUST still fail closed when the tenant log is absent.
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
        Some(&DeterministicSigner),
    )?;
    assert_eq!(code, MunioExitCode::ValidationError);
    assert!(out.contains("\"status\":\"error\""));
    assert!(out.contains("does not exist"));
    assert!(err.is_empty());

    // Serve fails closed with PolicyRefused in both text and JSON modes.
    let (code, _, err) = run_cli(&["anchor", "serve", "--anchor-dir", &anchor_str])?;
    assert_eq!(code, MunioExitCode::PolicyRefused);
    assert!(err.contains(REASON_SIGNING_PROVIDER_UNAVAILABLE));

    let (code, out, _) = run_cli(&["anchor", "serve", "--anchor-dir", &anchor_str, "-o", "json"])?;
    assert_eq!(code, MunioExitCode::PolicyRefused);
    assert!(out.contains(REASON_SIGNING_PROVIDER_UNAVAILABLE));

    // Missing required flags and validation errors.
    assert_eq!(run_cli(&["anchor", "init"])?.0, MunioExitCode::UsageError);
    assert_eq!(
        run_cli(&["anchor", "init", "--anchor-dir", &anchor_str])?.0,
        MunioExitCode::UsageError
    );
    assert_eq!(
        run_cli(&[
            "anchor",
            "init",
            "--anchor-dir",
            &anchor_str,
            "--principal",
            "INVALID UPPERCASE!",
            "--trust-config",
            &trust_cfg_str,
        ])?
        .0,
        MunioExitCode::ValidationError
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
        MunioExitCode::ValidationError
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
        MunioExitCode::ValidationError
    );
    assert_eq!(
        run_cli(&["anchor", "verify-log", "--anchor-dir", &anchor_str])?.0,
        MunioExitCode::UsageError
    );
    assert_eq!(
        run_cli(&[
            "anchor",
            "verify-log",
            "--anchor-dir",
            &anchor_str,
            "--tenant",
            "bad-uuid",
            "--trust-config",
            &trust_cfg_str,
            "--no-rollback-check",
        ])?
        .0,
        MunioExitCode::ValidationError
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
        MunioExitCode::ValidationError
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
    let cfg = ApproverPrincipalConfig::new_allowing_empty_exclusions(PrincipalId::parse(
        "anchor:isolated",
    )?)
    .with_bound_trusted_keys(&DeterministicSigner::trusted_keys(suite))?
    .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite);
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
    for idx in 0..threads {
        let root = anchor_dir.clone();
        let b = Arc::clone(&barrier);
        let keys = trusted_keys.clone();
        handles.push(thread::spawn(
            move || -> Result<PrincipalId, ApproverError> {
                let principal = PrincipalId::parse(&format!("anchor:racer-{idx}"))
                    .map_err(|e| ApproverError::InvalidPrincipal(e.to_string()))?;
                let cfg = ApproverPrincipalConfig::new_allowing_empty_exclusions(principal)
                    .with_bound_trusted_keys(&keys)?
                    .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite);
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
    let anchor_principal = PrincipalId::parse("anchor:root-ctx-1")?;
    let mgmt_principal = PrincipalId::parse("mgmt:root-ctx-1")?;
    let pcfg = ApproverPrincipalConfig::new(anchor_principal, [mgmt_principal])?
        .with_bound_trusted_keys(&trusted_keys)?
        .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite);
    let hw_store = Arc::new(FileTenantHighWaterStore::create(&hw_dir)?);
    let authority_cfg = AnchorAuthorityConfig::new(suite, DeterministicSigner::signing_keys(suite))
        .with_high_water_store(hw_store)
        .with_excluded_governance_keys(vec![TrustedComponentKey {
            algorithm: String::from("ed25519"),
            key_id: String::from("gov-distinct-0"),
            public_key: vec![0x42u8; 32],
        }])
        .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
            trusted_keys.clone(),
            Arc::new(DeterministicSigner),
        ));
    let mut host = ApproverAnchorHost::open(&anchor_dir, pcfg, authority_cfg, DeterministicSigner)?;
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
    let _reg =
        GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
            root_epoch: 1,
            governance_suite: suite,
            trusted_keys: gov_keys.clone(),
        }])?;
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
        "{{\"governance_keys\":[{}],\"governance_trust_root\":{{\"governance_suite\":\"{}\",\"root_epoch\":1,\"trusted_keys\":[{}]}},\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"{}\",\"trusted_keys\":[{}]}}\n",
        format_keys(&gov_keys),
        suite.as_str(),
        format_keys(&gov_keys),
        suite.as_str(),
        format_keys(&trusted_keys),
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
        Some(&DeterministicSigner),
    )?;
    assert_eq!(code, MunioExitCode::ValidationError);
    assert!(
        err.contains(
            "trust config specifies governance_trust_root without host verification context expected_trust_root"
        ),
        "unexpected stderr: {err}"
    );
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
    let pcfg = ApproverPrincipalConfig::new(anchor_principal, [mgmt_principal])?
        .with_bound_trusted_keys(&trusted_keys)?
        .with_bound_crypto_policy(CryptoProfile::HybridDefenseInDepth, suite);
    let hw_store = Arc::new(FileTenantHighWaterStore::create(&hw_dir)?);
    let authority_cfg = AnchorAuthorityConfig::new(suite, DeterministicSigner::signing_keys(suite))
        .with_high_water_store(hw_store)
        .with_excluded_governance_keys(vec![TrustedComponentKey {
            algorithm: String::from("ed25519"),
            key_id: String::from("gov-reason-dash-0"),
            public_key: vec![0x42u8; 32],
        }])
        .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
            trusted_keys,
            Arc::new(DeterministicSigner),
        ));
    let host = ApproverAnchorHost::open(&anchor_dir, pcfg, authority_cfg, DeterministicSigner)?;
    drop(host);
    let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789d2")?;

    // Invalid hex nibble in public_key_hex returns structured reason="invalid_trust_config".
    let bad_hex_tc = dir.path().join("bad-hex-trust.json");
    write_restricted_file(
        &bad_hex_tc,
        b"{\"governance_keys\":[],\"profile\":\"hybrid-defense-in-depth\",\"suite\":\"mns3-ed25519-mldsa65-slh192s-01\",\"trusted_keys\":[{\"algorithm\":\"ed25519\",\"key_id\":\"anc-0\",\"public_key_hex\":\"zzzz\"}]}\n",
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
        None,
    )?;
    assert_ne!(inline_code, MunioExitCode::UsageError);
    assert!(!inline_err.contains("missing value"));

    Ok(())
}

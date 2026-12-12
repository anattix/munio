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
use munio_crypto::registry::SignatureSuite;
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::TrustedComponentKey;
use munio_custody::secret::SecretVec;
use munio_custody::sign::{CustodySignError, SignatureSigner, SigningComponentKey};
use munio_kernel::trust::FloorVector;
use munio_trust_anchor::{
    AnchorAuthorityConfig, AnchorTailAuthenticator, AnchoredFloorRecord, GENESIS_PREV_DIGEST,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct HermeticTempDir(PathBuf);

impl HermeticTempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let base = std::env::var_os("MUNIO_TEST_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let pid = std::process::id();
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = base.join(format!("{prefix}-{pid}-{seq}"));
        let _ = fs::remove_dir_all(&path);
        munio_trust_anchor::fs_guard::create_restricted_dir(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

fn write_restricted_file(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    use std::io::Write as _;
    let mut opts = fs::OpenOptions::new();
    munio_trust_anchor::fs_guard::configure_restricted_rw_create(&mut opts)?;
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
    fn derive_pk(algorithm: &str, secret_key: &[u8]) -> Vec<u8> {
        try_sha512_parts(&[
            b"munio.approver.accept.pk.v1",
            algorithm.as_bytes(),
            secret_key,
        ])
        .map(|d| d.as_bytes()[..32].to_vec())
        .unwrap_or_default()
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
            String::from(
                "{\"algorithm\":\"ed25519\",\"key_id\":\"gov-distinct-0\",\"public_key_hex\":\"01020304\"}",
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
    .with_bound_trusted_keys(&trusted_keys)?;
    let mut authority_cfg =
        AnchorAuthorityConfig::new(suite, DeterministicSigner::signing_keys(suite))
            .with_ephemeral_in_memory_high_water_store()
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                trusted_keys,
                Arc::new(DeterministicSigner),
            ));
    authority_cfg
        .excluded_governance_key_ids
        .push(String::from("gov-distinct-0"));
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
    let other_cfg = ApproverPrincipalConfig::new(other_principal.clone(), [mgmt_principal])?;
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
    ])?;
    assert_eq!(code, MunioExitCode::CryptoProfileUnavailable);
    assert!(err.contains(REASON_SIGNATURE_VERIFIER_UNAVAILABLE));

    // With a cryptographic verifier backend, verify-log authenticates every signature.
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
            "-o",
            "text",
        ],
        Some(&DeterministicSigner),
    )?;
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains("verified principal=anchor:independent-approver-1"));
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
            "-o",
            "json",
        ],
        Some(&DeterministicSigner),
    )?;
    assert_eq!(code, MunioExitCode::Ok, "stderr: {err}");
    assert!(out.contains("\"verified\":true"));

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
    fs::write(&log_path, &tampered)?;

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

    // Help and version surfaces.
    let (code, out, _) = run_cli(&[])?;
    assert_eq!(code, MunioExitCode::Ok);
    assert!(out.contains("munio-approve"));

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
    ])?;
    assert_eq!(code, MunioExitCode::PolicyRefused);
    assert!(err.contains("distinct"));

    let trust_cfg_path = dir.path().join("cli-trust.json");
    write_restricted_file(
        &trust_cfg_path,
        DeterministicSigner::trust_config_json(SignatureSuite::Mns3Ed25519MlDsa65Slh192s, false)
            .as_bytes(),
    )?;
    let trust_cfg_str = trust_cfg_path.to_string_lossy().into_owned();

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
    assert!(out.contains("log_present=false entries=0"));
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
            "INVALID UPPERCASE!"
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
            "BAD!"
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
    munio_trust_anchor::fs_guard::create_restricted_dir(&store_dir)?;
    write_restricted_file(&store_dir.join(".munio-store-kind"), b"floor-store-v1\n")?;
    let cfg = ApproverPrincipalConfig::new_allowing_empty_exclusions(PrincipalId::parse(
        "anchor:isolated",
    )?);
    assert!(bind_anchor_principal(&store_dir, &cfg).is_err());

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

    for idx in 0..threads {
        let root = anchor_dir.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(
            move || -> Result<PrincipalId, ApproverError> {
                let principal = PrincipalId::parse(&format!("anchor:racer-{idx}"))
                    .map_err(|e| ApproverError::InvalidPrincipal(e.to_string()))?;
                let cfg = ApproverPrincipalConfig::new_allowing_empty_exclusions(principal);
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

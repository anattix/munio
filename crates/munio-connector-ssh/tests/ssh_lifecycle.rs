//! End-to-end SSH-2.0 agentless connector conformance and adversarial integration tests.
//!
//! Exercises:
//! - Non-secret `SSH_MSG_KEXINIT` capability probing prior to credential acquisition;
//! - RFC 10042 `mlkem768x25519-sha256` hybrid-PQ KEX floor enforcement and refusal of classical
//!   peers without an authorized exception (`LIM-SSH-PQ`);
//! - `sntrup761x25519-sha512` is never offered by default, is skipped by `probe_kexinit` in favor
//!   of offerable KEX algorithms (preventing false-positive appraisal when a peer offers both
//!   `sntrup761x25519-sha512` and a classical KEX), and is unconditionally refused on live
//!   handshakes (while direct appraisal with `sntrup761x25519-sha512` still tags
//!   `lattice_only_pq`);
//! - Zero-TOFU host identity verification via both pre-enrolled host public-key SHA-512 pins and
//!   pinned OpenSSH Host CA roots (`SSH_CERT_TYPE_HOST`, exact principal, conservative clock
//!   uncertainty window, fail-closed critical options, cryptographic CA verification), plus
//!   OpenSSH `PROTOCOL.u2f` security-key signature framing (`flags || counter`);
//! - Short-lived OpenSSH user certificate (cryptographically verified via `SshUserCaVerifier`)
//!   and public-key client authentication bound to `BoundCredential` and raw `SshSessionId`
//!   (`build_rfc4252_publickey_signing_payload`), plus unconditional refusal of password,
//!   keyboard-interactive, and `none` methods;
//! - Windows in-box OpenSSH `>= 7.9` floor enforcement with explicit `is_jea_equivalent() == false`;
//! - Fixed signed adapter execution over canonical MCJ-1 structured stdin/stdout (zero shell
//!   interpolation), tampered adapter binary digest rejection, reboot-spanning boot-identity
//!   probing, mid-flight `ConnectionLost`, and distinct exit status / exit signal / stdout
//!   truncation handling.

use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};

use munio_approver_verify::subject::ImpactClass;
use munio_approver_verify::verifier::TrustedEpochFloors;
use munio_connector_ssh::{
    AdapterPlatform, ChannelLimits, ChannelOutput, ExitOutcome, FixedSignedAdapter,
    OPENSSH_CERT_TYPE_HOST, OPENSSH_CERT_TYPE_USER, OpenSshCertificate, SSH_STRICT_KEX_CLIENT_EXT,
    SSH_STRICT_KEX_SERVER_EXT, SshAuthMechanism, SshAuthProvider, SshAuthToken, SshClock,
    SshConnector, SshConnectorConfig, SshEndpoint, SshError, SshHostCaPolicy, SshHostCaRevocations,
    SshHostCaVerifier, SshHostIdentityPolicy, SshHostPrincipalBinding, SshHostSignatureVerifier,
    SshKexInit, SshKexProbeResult, SshOperationDeadline, SshOperationTimeouts, SshPublicKeyAuth,
    SshSessionId, SshSkSignatureMetadata, SshTransport, SshTransportObservation,
    SshTransportPolicy, SshUserCaVerifier, SshUserCertificateAuth, SshWireWriter,
    TypedSshOperation, UnverifiedExchangeHashSignature, build_rfc4252_publickey_signing_payload,
    encode_ed25519_public_key_blob, encode_ssh_signature_blob, encode_ssh_sk_signature_blob,
    is_kex_signaling_marker,
};
use munio_contracts::digest::{DOMAIN_SSH_ADAPTER_EVIDENCE_SHA512_TAG, Sha512Digest};
use munio_contracts::ids::TenantId;
use munio_contracts::mcj1::{self, JsonValue};
use munio_crypto::digest::{try_sha512, try_sha512_domain};
use munio_crypto::registry::CryptoProfile;
use munio_execution::{
    AgentlessConnector, AgentlessStepInput, BoundCredential, ConnectorCryptoFloor,
    ConnectorProfile, ConnectorStepResult, ConnectorTransport, ExecutionError, LIMIT_SSH_PQ,
    PostconditionResult, RebootBootObservation, SSH_PQ_KEX_LATTICE_ONLY, SSH_PQ_KEX_PREFERRED,
    TransportAppraisalContext, TransportAppraisalInput, VerifiedTransportAppraisal,
    appraise_transport_floor,
};

fn digest(b: u8) -> Sha512Digest {
    Sha512Digest::from_bytes([b; 64])
}

struct MockCaVerifier {
    expected_sig: Vec<u8>,
}

impl SshHostCaVerifier for MockCaVerifier {
    fn verify_host_cert_signature(
        &self,
        _ca_key_blob: &[u8],
        signature_algorithm: &str,
        _signed_bytes: &[u8],
        signature: &[u8],
    ) -> Result<(), SshError> {
        if signature_algorithm == "ssh-ed25519" && signature == self.expected_sig.as_slice() {
            Ok(())
        } else {
            Err(SshError::HostCertificateInvalid(
                "mock Host CA signature mismatch",
            ))
        }
    }
}

fn compute_mock_user_ca_sig(ca_key_blob: &[u8], signed_bytes: &[u8]) -> Result<Vec<u8>, SshError> {
    let mut msg = Vec::with_capacity(ca_key_blob.len() + signed_bytes.len());
    msg.extend_from_slice(ca_key_blob);
    msg.extend_from_slice(signed_bytes);
    let mac = try_sha512(&msg)
        .map_err(|_| SshError::AuthFailed("failed to compute mock user CA signature"))?;
    encode_ssh_signature_blob("ssh-ed25519", mac.as_bytes())
}

fn sign_mock_user_cert(raw_blob: &[u8]) -> Result<Vec<u8>, SshError> {
    let parsed = OpenSshCertificate::parse(raw_blob)?;
    let sig = compute_mock_user_ca_sig(&parsed.signature_key, &parsed.signed_bytes)?;
    let mut w = SshWireWriter::new();
    w.write_raw(&parsed.signed_bytes);
    w.write_bytes(&sig)?;
    Ok(w.into_bytes())
}

struct MockUserCaVerifier;

impl SshUserCaVerifier for MockUserCaVerifier {
    fn verify_user_cert_signature(
        &self,
        ca_key_blob: &[u8],
        signature_algorithm: &str,
        signed_bytes: &[u8],
        signature: &[u8],
    ) -> Result<(), SshError> {
        if signature_algorithm != "ssh-ed25519" {
            return Err(SshError::AuthFailed("unexpected mock User CA sig alg"));
        }
        let expected = compute_mock_user_ca_sig(ca_key_blob, signed_bytes)?;
        if signature == expected.as_slice() {
            Ok(())
        } else {
            Err(SshError::AuthFailed("mock User CA signature mismatch"))
        }
    }
}

struct MockHostSigVerifier {
    expected_host_key: Vec<u8>,
    expected_alg: String,
    expected_sig: Vec<u8>,
}

impl MockHostSigVerifier {
    fn for_key(host_key_blob: Vec<u8>) -> Self {
        let signer_key = OpenSshCertificate::parse(&host_key_blob)
            .map_or(host_key_blob, |cert| cert.subject_public_key_blob);
        Self {
            expected_host_key: signer_key,
            expected_alg: String::from("ssh-ed25519"),
            expected_sig: encode_ssh_signature_blob("ssh-ed25519", b"valid-mock-exchange-hash-sig")
                .unwrap_or_default(),
        }
    }

    fn with_expected(host_key_blob: Vec<u8>, expected_alg: &str, expected_sig: Vec<u8>) -> Self {
        let signer_key = OpenSshCertificate::parse(&host_key_blob)
            .map_or(host_key_blob, |cert| cert.subject_public_key_blob);
        Self {
            expected_host_key: signer_key,
            expected_alg: expected_alg.to_owned(),
            expected_sig,
        }
    }
}

impl SshHostSignatureVerifier for MockHostSigVerifier {
    fn verify_exchange_hash_signature(
        &self,
        expected_host_key_blob: &[u8],
        signature_algorithm: &str,
        exchange_hash: &[u8],
        signature_bytes: &[u8],
    ) -> Result<(), SshError> {
        if expected_host_key_blob == self.expected_host_key.as_slice()
            && signature_algorithm == self.expected_alg
            && !exchange_hash.is_empty()
            && signature_bytes == self.expected_sig.as_slice()
        {
            Ok(())
        } else {
            Err(SshError::HostKeyMismatch)
        }
    }
}

fn make_client_pk_auth(
    username: &str,
    seed: u8,
) -> Result<(SshAuthMechanism, Sha512Digest), Box<dyn std::error::Error>> {
    let blob = encode_ed25519_public_key_blob(&[seed; 32])?;
    let pin = try_sha512(&blob)?;
    Ok((
        SshAuthMechanism::PublicKey(SshPublicKeyAuth {
            username: username.to_owned(),
            key_algorithm: String::from("ssh-ed25519"),
            public_key_blob: blob,
            public_key_sha512: pin,
        }),
        pin,
    ))
}

struct MockAuthProvider {
    calls: usize,
    last_session_id_raw: Option<Vec<u8>>,
    last_session_id: Option<Sha512Digest>,
}

impl MockAuthProvider {
    const fn new() -> Self {
        Self {
            calls: 0,
            last_session_id_raw: None,
            last_session_id: None,
        }
    }
}

impl SshAuthProvider for MockAuthProvider {
    fn acquire_auth_token(
        &mut self,
        mechanism: &SshAuthMechanism,
        session_id: &SshSessionId,
        _credential: &BoundCredential,
    ) -> Result<SshAuthToken, SshError> {
        self.calls += 1;
        self.last_session_id_raw = Some(session_id.as_bytes().to_vec());
        self.last_session_id = Some(session_id.sha512());
        let signing_payload = build_rfc4252_publickey_signing_payload(session_id, mechanism)?;
        SshAuthToken::new(signing_payload)
    }
}

struct MockSshServer {
    server_banner: String,
    server_kexinit: SshKexInit,
    override_observed_kex: Option<String>,
    strict_kex_enforced: bool,
    override_exchange_hash_signature: Option<Option<UnverifiedExchangeHashSignature>>,
    host_key_blob: Option<Vec<u8>>,
    exchange_hash: Vec<u8>,
    session_id_sha512: Sha512Digest,
    client_kex_offers_captured: Vec<Vec<String>>,
    captured_auth_tokens: Vec<Vec<u8>>,
    captured_exec_commands: Vec<String>,
    captured_stdins: Vec<Vec<u8>>,
    scripted_outputs: VecDeque<Result<ChannelOutput, SshError>>,
    connect_calls: usize,
    auth_calls: usize,
    close_calls: usize,
}

impl MockSshServer {
    fn new(banner: &str, server_kex: &[&str], host_key_blob: Option<Vec<u8>>) -> Self {
        let exchange_hash = b"mock-ssh-server-exchange-hash-32".to_vec();
        let session_id_sha512 = try_sha512(&exchange_hash).unwrap_or_else(|_| digest(0x91));
        Self {
            server_banner: banner.to_owned(),
            server_kexinit: kex_packet(server_kex, &["ssh-ed25519"]),
            override_observed_kex: None,
            strict_kex_enforced: true,
            override_exchange_hash_signature: None,
            host_key_blob,
            exchange_hash,
            session_id_sha512,
            client_kex_offers_captured: Vec::new(),
            captured_auth_tokens: Vec::new(),
            captured_exec_commands: Vec::new(),
            captured_stdins: Vec::new(),
            scripted_outputs: VecDeque::new(),
            connect_calls: 0,
            auth_calls: 0,
            close_calls: 0,
        }
    }

    fn push_json_stdout(&mut self, json: String) {
        self.scripted_outputs.push_back(Ok(ChannelOutput {
            stdout: json.into_bytes(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            exit: ExitOutcome::ExitStatus(0),
        }));
    }
}

impl SshTransport for MockSshServer {
    type Connection = u64;

    fn probe_kexinit(
        &mut self,
        _endpoint: &SshEndpoint,
        _deadline: SshOperationDeadline,
    ) -> Result<SshKexProbeResult, SshError> {
        let encoded = self.server_kexinit.encode()?;
        let presented_digest = match &self.host_key_blob {
            Some(blob) => Some(
                try_sha512(blob).map_err(|_| SshError::Wire("failed to hash probe host key"))?,
            ),
            None => None,
        };
        SshKexProbeResult::from_wire_probe(&self.server_banner, &encoded, presented_digest)
    }

    fn connect(
        &mut self,
        policy: &SshTransportPolicy,
        _deadline: SshOperationDeadline,
    ) -> Result<(Self::Connection, SshTransportObservation), SshError> {
        self.connect_calls += 1;
        let client_kexinit = policy.build_client_kexinit([0x42; 16]);
        self.client_kex_offers_captured
            .push(client_kexinit.kex_algorithms.clone());
        let observed_ssh_kex = self
            .override_observed_kex
            .clone()
            .or_else(|| {
                client_kexinit
                    .kex_algorithms
                    .iter()
                    .find(|c| {
                        !is_kex_signaling_marker(c)
                            && self.server_kexinit.kex_algorithms.contains(c)
                    })
                    .cloned()
            })
            .unwrap_or_else(|| String::from("no-common-kex"));
        let exchange_hash_signature = match &self.override_exchange_hash_signature {
            Some(explicit) => explicit.clone(),
            None => self
                .host_key_blob
                .as_ref()
                .map(|_| -> Result<_, SshError> {
                    Ok(UnverifiedExchangeHashSignature {
                        signature_algorithm: String::from("ssh-ed25519"),
                        exchange_hash: self.exchange_hash.clone(),
                        signature_bytes: encode_ssh_signature_blob(
                            "ssh-ed25519",
                            b"valid-mock-exchange-hash-sig",
                        )?,
                    })
                })
                .transpose()?,
        };
        Ok((
            self.connect_calls as u64,
            SshTransportObservation {
                server_banner: self.server_banner.clone(),
                client_kexinit,
                server_kexinit: self.server_kexinit.clone(),
                observed_ssh_kex,
                strict_kex_enforced: self.strict_kex_enforced,
                presented_host_key_blob: self.host_key_blob.clone(),
                exchange_hash_signature,
                session_id_sha512: self.session_id_sha512,
            },
        ))
    }

    fn authenticate(
        &mut self,
        _conn: &mut Self::Connection,
        mechanism: &SshAuthMechanism,
        token: &SshAuthToken,
        _deadline: SshOperationDeadline,
    ) -> Result<(), SshError> {
        let expected_sid = SshSessionId::from_raw(self.exchange_hash.clone())?;
        let expected_payload = build_rfc4252_publickey_signing_payload(&expected_sid, mechanism)?;
        if token.as_bytes() != expected_payload.as_slice() {
            return Err(SshError::AuthFailed(
                "mock SSH server rejected RFC 4252 publickey signing payload mismatch",
            ));
        }
        self.captured_auth_tokens.push(token.as_bytes().to_vec());
        self.auth_calls += 1;
        Ok(())
    }

    fn exec_fixed_adapter(
        &mut self,
        _conn: &mut Self::Connection,
        exec_command: &str,
        stdin_bytes: &[u8],
        _limits: ChannelLimits,
        _deadline: SshOperationDeadline,
    ) -> Result<ChannelOutput, SshError> {
        self.captured_exec_commands.push(exec_command.to_owned());
        self.captured_stdins.push(stdin_bytes.to_vec());
        self.scripted_outputs
            .pop_front()
            .unwrap_or(Err(SshError::Transport("no scripted output queued")))
    }

    fn close(&mut self, _conn: Self::Connection) {
        self.close_calls += 1;
    }
}

fn kex_packet(kex: &[&str], host_keys: &[&str]) -> SshKexInit {
    let mut kex_algorithms: Vec<String> = kex.iter().map(|&s| s.to_owned()).collect();
    if !kex_algorithms
        .iter()
        .any(|alg| alg == SSH_STRICT_KEX_SERVER_EXT)
    {
        kex_algorithms.push(SSH_STRICT_KEX_SERVER_EXT.to_owned());
    }
    SshKexInit {
        cookie: [0x24; 16],
        kex_algorithms,
        server_host_key_algorithms: host_keys.iter().map(|&s| s.to_owned()).collect(),
        encryption_c2s: vec!["chacha20-poly1305@openssh.com".to_owned()],
        encryption_s2c: vec!["chacha20-poly1305@openssh.com".to_owned()],
        mac_c2s: vec!["hmac-sha2-512-etm@openssh.com".to_owned()],
        mac_s2c: vec!["hmac-sha2-512-etm@openssh.com".to_owned()],
        compression_c2s: vec!["none".to_owned()],
        compression_s2c: vec!["none".to_owned()],
        languages_c2s: Vec::new(),
        languages_s2c: Vec::new(),
        first_kex_packet_follows: false,
    }
}

fn build_profile(
    tenant: &TenantId,
    endpoint: &str,
    pin: Sha512Digest,
) -> Result<ConnectorProfile, ExecutionError> {
    ConnectorProfile::new(
        tenant.clone(),
        String::from("ssh-prod-01"),
        String::from("target-linux-01"),
        ConnectorTransport::Ssh,
        ConnectorCryptoFloor::SshHybridPqKexOrAuthorizedException,
        endpoint.to_owned(),
        Some(pin),
        None,
        None,
        2,
        1,
    )
}

fn appraise_ssh(
    tenant: &TenantId,
    profile: &ConnectorProfile,
    crypto_profile: CryptoProfile,
    observed: &TransportAppraisalInput,
    now_unix: u64,
) -> Result<VerifiedTransportAppraisal, ExecutionError> {
    let ctx = TransportAppraisalContext {
        tenant_id: tenant,
        crypto_profile,
        impact_class: ImpactClass::StandardChange,
        target_id: "target-linux-01",
        plan_digest: Some(digest(0x33)),
        authorized_target_set: None,
        now_unix,
        transport_exception: None,
        legacy_mechanism_exception: None,
        min_epochs: TrustedEpochFloors {
            min_trust_epoch: 0,
            min_revocation_epoch: 0,
            min_profile_epoch: 0,
            min_key_set_epoch: 0,
            min_recovery_generation: 0,
        },
    };
    appraise_transport_floor(profile, observed, &ctx)
}

fn make_input() -> AgentlessStepInput {
    AgentlessStepInput {
        target_id: String::from("target-linux-01"),
        step_id: String::from("action-apply-pkg"),
        impact_class: ImpactClass::StandardChange,
        plan_digest: digest(0x33),
        sealed_refs: None,
    }
}

fn make_cred(tenant: &TenantId, mat: Sha512Digest) -> Result<BoundCredential, ExecutionError> {
    BoundCredential::new(
        tenant.clone(),
        String::from("op-patch-linux"),
        String::from("lease-patch-linux"),
        digest(0x33),
        String::from("action-apply-pkg"),
        String::from("target-linux-01"),
        1_700_000_000,
        1_700_003_600,
        mat,
    )
}

struct FixedClock(u64);

impl SshClock for FixedClock {
    fn now_unix(&self) -> Result<u64, SshError> {
        Ok(self.0)
    }
}

struct SequenceClock {
    points: Vec<u64>,
    idx: Cell<usize>,
}

impl SequenceClock {
    fn new(points: &[u64]) -> Self {
        Self {
            points: points.to_vec(),
            idx: Cell::new(0),
        }
    }
}

impl SshClock for SequenceClock {
    fn now_unix(&self) -> Result<u64, SshError> {
        let i = self.idx.get();
        self.idx.set(i + 1);
        Ok(self
            .points
            .get(i)
            .copied()
            .unwrap_or_else(|| self.points.last().copied().unwrap_or(0)))
    }
}

fn deterministic_test_nonce(len: usize) -> Vec<u8> {
    let mut state: u64 = 0x5353_485F_494E_5447;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        let block = (z ^ (z >> 31)).to_le_bytes();
        let remaining = len.saturating_sub(out.len());
        out.extend(block.into_iter().take(remaining));
    }
    out
}

fn adapter_json(
    bin_digest: Sha512Digest,
    op: &str,
    status: &str,
    extra: &[(&str, JsonValue)],
) -> String {
    let mut obj = BTreeMap::new();
    obj.insert(
        String::from("adapter_binary_sha512"),
        JsonValue::String(bin_digest.to_hex()),
    );
    obj.insert(String::from("operation"), JsonValue::String(op.to_owned()));
    obj.insert(
        String::from("plan_digest"),
        JsonValue::String(digest(0x33).to_hex()),
    );
    obj.insert(String::from("status"), JsonValue::String(status.to_owned()));
    obj.insert(
        String::from("step_id"),
        JsonValue::String(String::from("action-apply-pkg")),
    );
    obj.insert(
        String::from("target_id"),
        JsonValue::String(String::from("target-linux-01")),
    );
    for (k, v) in extra {
        obj.insert((*k).to_owned(), v.clone());
    }
    JsonValue::Object(obj)
        .to_canonical_string()
        .unwrap_or_default()
}

#[test]
fn unix_ssh_end_to_end_probe_apply_verify_reboot_and_release()
-> Result<(), Box<dyn std::error::Error>> {
    let tenant = TenantId::parse("11111111-2222-4333-8444-555555555555")?;
    let host_key_blob = encode_ed25519_public_key_blob(&[0x11; 32])?;
    let host_pin = try_sha512(&host_key_blob)?;
    let bin_digest = digest(0x44);

    let endpoint = SshEndpoint::parse("linux01.example:22")?;
    let adapter = FixedSignedAdapter::new(
        AdapterPlatform::Unix,
        "/usr/libexec/munio/munio-ssh-adapter",
        bin_digest,
    )?;
    let (auth_mech, client_pk_pin) = make_client_pk_auth("munio_svc", 0x55)?;
    let cfg = SshConnectorConfig::new(
        endpoint,
        SshHostIdentityPolicy::PinnedHostKey {
            wire_key_type: String::from("ssh-ed25519"),
            expected_sha512: host_pin,
        },
        auth_mech,
        adapter,
        ChannelLimits::default(),
    )?;

    let mut server = MockSshServer::new(
        "SSH-2.0-OpenSSH_10.0",
        &[SSH_PQ_KEX_PREFERRED, "curve25519-sha256"],
        Some(host_key_blob.clone()),
    );
    let expected_raw_h = server.exchange_hash.clone();
    let expected_session_id = server.session_id_sha512;
    server.push_json_stdout(adapter_json(bin_digest, "invoke-step", "applied", &[]));
    server.push_json_stdout(adapter_json(
        bin_digest,
        "verify-postcondition",
        "verified",
        &[],
    ));
    let boot_a = digest(0xA1);
    let boot_b = digest(0xB2);
    server.push_json_stdout(adapter_json(
        bin_digest,
        "invoke-step",
        "reboot_required",
        &[("pre_reboot_boot_digest", JsonValue::String(boot_a.to_hex()))],
    ));
    server.push_json_stdout(adapter_json(
        bin_digest,
        "probe-boot-identity",
        "ok",
        &[
            ("boot_digest", JsonValue::String(boot_b.to_hex())),
            ("effect_already_applied", JsonValue::Bool(true)),
        ],
    ));

    let mut connector = SshConnector::new(
        cfg,
        server,
        MockAuthProvider::new(),
        MockCaVerifier {
            expected_sig: Vec::new(),
        },
        MockUserCaVerifier,
        MockHostSigVerifier::for_key(host_key_blob),
        FixedClock(1_700_000_100),
    );

    // 1. Non-secret KEXINIT probe acquires zero credentials.
    let probe = connector.probe_kexinit()?;
    assert_eq!(connector.auth_provider_ref().calls, 0);
    assert_eq!(
        probe
            .preferred_offered_kex_for_profile(CryptoProfile::HybridDefenseInDepth)
            .as_deref(),
        Some(SSH_PQ_KEX_PREFERRED)
    );

    // 2. Centralized transport floor appraisal in munio-execution.
    let profile = build_profile(&tenant, "linux01.example:22", host_pin)?;
    let appraisal = appraise_ssh(
        &tenant,
        &profile,
        CryptoProfile::HybridDefenseInDepth,
        &probe.to_appraisal_input(CryptoProfile::HybridDefenseInDepth),
        1_700_000_100,
    )?;
    assert!(!appraisal.lattice_only_pq());

    // 3. Acquire session and verify client NEVER offered sntrup761x25519-sha512.
    let cred = make_cred(&tenant, client_pk_pin)?;
    let mut session = connector.acquire(&appraisal, &cred)?;
    assert_eq!(connector.auth_provider_ref().calls, 1);
    assert_eq!(
        connector.auth_provider_ref().last_session_id_raw.as_deref(),
        Some(expected_raw_h.as_slice())
    );
    assert_eq!(
        connector.auth_provider_ref().last_session_id,
        Some(expected_session_id)
    );
    assert_eq!(
        session.handshake().session_id().as_bytes(),
        expected_raw_h.as_slice()
    );
    assert_eq!(connector.transport_ref().captured_auth_tokens.len(), 1);
    assert_eq!(
        connector.transport_ref().client_kex_offers_captured[0],
        vec![
            SSH_PQ_KEX_PREFERRED.to_owned(),
            SSH_STRICT_KEX_CLIENT_EXT.to_owned(),
        ]
    );
    let props = connector.negotiated_properties(&session)?;
    assert_eq!(props.host_endpoint, "linux01.example:22");
    assert_eq!(
        props.observed.ssh_kex_algorithm.as_deref(),
        Some(SSH_PQ_KEX_PREFERRED)
    );
    assert_eq!(props.observed.presented_host_identity, Some(host_pin));

    // 4. Execute step + independent postcondition + reboot + post-reboot probe.
    let input = make_input();
    assert!(matches!(
        connector.execute_step(&mut session, &input)?,
        ConnectorStepResult::Applied { .. }
    ));
    assert!(matches!(
        connector.verify_postcondition(&mut session, &input)?,
        PostconditionResult::Verified { .. }
    ));
    assert_eq!(
        connector.execute_step(&mut session, &input)?,
        ConnectorStepResult::RebootRequired {
            pre_reboot_boot_digest: boot_a
        }
    );
    assert_eq!(
        connector.probe_boot_identity(&mut session, &input)?,
        RebootBootObservation {
            boot_digest: boot_b,
            effect_already_applied: true,
        }
    );

    // Confirm zero shell interpolation in fixed adapter commands.
    assert_eq!(
        connector.transport_ref().captured_exec_commands,
        vec![
            "/usr/libexec/munio/munio-ssh-adapter invoke-step",
            "/usr/libexec/munio/munio-ssh-adapter verify-postcondition",
            "/usr/libexec/munio/munio-ssh-adapter invoke-step",
            "/usr/libexec/munio/munio-ssh-adapter probe-boot-identity",
        ]
    );
    assert_eq!(connector.transport_ref().captured_stdins.len(), 4);

    connector.release(session);
    assert_eq!(connector.transport_ref().close_calls, 1);
    Ok(())
}

#[test]
fn classical_only_peer_fails_lim_ssh_pq_before_credential_acquisition()
-> Result<(), Box<dyn std::error::Error>> {
    let tenant = TenantId::parse("11111111-2222-4333-8444-555555555555")?;
    let host_key_blob = encode_ed25519_public_key_blob(&[0x22; 32])?;
    let host_pin = try_sha512(&host_key_blob)?;

    let endpoint = SshEndpoint::parse("legacy01.example:22")?;
    let adapter = FixedSignedAdapter::new(
        AdapterPlatform::Unix,
        "/usr/libexec/munio/munio-ssh-adapter",
        digest(0x44),
    )?;
    let (auth_mech, _) = make_client_pk_auth("munio_svc", 0x55)?;
    let cfg = SshConnectorConfig::new(
        endpoint,
        SshHostIdentityPolicy::PinnedHostKey {
            wire_key_type: String::from("ssh-ed25519"),
            expected_sha512: host_pin,
        },
        auth_mech,
        adapter,
        ChannelLimits::default(),
    )?;
    let server = MockSshServer::new(
        "SSH-2.0-OpenSSH_8.9",
        &["curve25519-sha256", "ecdh-sha2-nistp384"],
        Some(host_key_blob.clone()),
    );
    let mut connector = SshConnector::new(
        cfg,
        server,
        MockAuthProvider::new(),
        MockCaVerifier {
            expected_sig: Vec::new(),
        },
        MockUserCaVerifier,
        MockHostSigVerifier::for_key(host_key_blob),
        FixedClock(1_700_000_100),
    );

    let probe = connector.probe_kexinit()?;
    let profile = build_profile(&tenant, "legacy01.example:22", host_pin)?;
    let err = appraise_ssh(
        &tenant,
        &profile,
        CryptoProfile::HybridDefenseInDepth,
        &probe.to_appraisal_input(CryptoProfile::HybridDefenseInDepth),
        1_700_000_100,
    );
    assert!(matches!(
        err,
        Err(ExecutionError::CryptoProfileUnavailable {
            limit_id: Some(LIMIT_SSH_PQ),
            ..
        })
    ));
    assert_eq!(connector.auth_provider_ref().calls, 0);
    assert_eq!(connector.transport_ref().connect_calls, 0);

    // CNSA 2.0 also refuses mlkem768x25519-sha256 without an authorized exception.
    let cnsa_err = appraise_ssh(
        &tenant,
        &profile,
        CryptoProfile::Cnsa2_0,
        &TransportAppraisalInput {
            tls_version: None,
            tls_named_group: None,
            ssh_kex_algorithm: Some(SSH_PQ_KEX_PREFERRED.to_owned()),
            presented_host_identity: Some(host_pin),
        },
        1_700_000_100,
    );
    assert!(matches!(
        cnsa_err,
        Err(ExecutionError::CryptoProfileUnavailable {
            limit_id: Some(LIMIT_SSH_PQ),
            ..
        })
    ));
    Ok(())
}

#[test]
fn sntrup_peer_never_offered_by_default_and_tagged_lattice_only_on_appraisal()
-> Result<(), Box<dyn std::error::Error>> {
    let tenant = TenantId::parse("11111111-2222-4333-8444-555555555555")?;
    let host_key_blob = encode_ed25519_public_key_blob(&[0x33; 32])?;
    let host_pin = try_sha512(&host_key_blob)?;

    let endpoint = SshEndpoint::parse("sntrup01.example:22")?;
    let adapter = FixedSignedAdapter::new(
        AdapterPlatform::Unix,
        "/usr/libexec/munio/munio-ssh-adapter",
        digest(0x44),
    )?;
    let (auth_mech, client_pk_pin) = make_client_pk_auth("munio_svc", 0x55)?;
    let cfg = SshConnectorConfig::new(
        endpoint,
        SshHostIdentityPolicy::PinnedHostKey {
            wire_key_type: String::from("ssh-ed25519"),
            expected_sha512: host_pin,
        },
        auth_mech,
        adapter,
        ChannelLimits::default(),
    )?;
    let server = MockSshServer::new(
        "SSH-2.0-OpenSSH_9.6",
        &[SSH_PQ_KEX_LATTICE_ONLY, "curve25519-sha256"],
        Some(host_key_blob.clone()),
    );
    let mut connector = SshConnector::new(
        cfg,
        server,
        MockAuthProvider::new(),
        MockCaVerifier {
            expected_sig: Vec::new(),
        },
        MockUserCaVerifier,
        MockHostSigVerifier::for_key(host_key_blob),
        FixedClock(1_700_000_100),
    );

    let probe = connector.probe_kexinit()?;
    // Probe skips sntrup761x25519-sha512 because the connector never offers it, surfacing the
    // offerable classical KEX so pre-dial appraisal fails closed (or matches an exception) cleanly.
    assert_eq!(
        probe
            .preferred_offered_kex_for_profile(CryptoProfile::HybridDefenseInDepth)
            .as_deref(),
        Some("curve25519-sha256")
    );
    let profile = build_profile(&tenant, "sntrup01.example:22", host_pin)?;
    let probe_appraisal_err = appraise_ssh(
        &tenant,
        &profile,
        CryptoProfile::HybridDefenseInDepth,
        &probe.to_appraisal_input(CryptoProfile::HybridDefenseInDepth),
        1_700_000_100,
    );
    assert!(matches!(
        probe_appraisal_err,
        Err(ExecutionError::CryptoProfileUnavailable {
            limit_id: Some(LIMIT_SSH_PQ),
            ..
        })
    ));
    assert_eq!(connector.transport_ref().connect_calls, 0);
    assert_eq!(connector.auth_provider_ref().calls, 0);

    // A peer offering ONLY sntrup761x25519-sha512 yields no offerable KEX during probing and
    // fails closed at appraisal before dialing.
    let sntrup_only_host_key = encode_ed25519_public_key_blob(&[0x34; 32])?;
    let sntrup_only_pin = try_sha512(&sntrup_only_host_key)?;
    let (only_auth, _) = make_client_pk_auth("munio_svc", 0x56)?;
    let only_cfg = SshConnectorConfig::new(
        SshEndpoint::parse("sntrup-only.example:22")?,
        SshHostIdentityPolicy::PinnedHostKey {
            wire_key_type: String::from("ssh-ed25519"),
            expected_sha512: sntrup_only_pin,
        },
        only_auth,
        FixedSignedAdapter::new(
            AdapterPlatform::Unix,
            "/usr/libexec/munio/munio-ssh-adapter",
            digest(0x44),
        )?,
        ChannelLimits::default(),
    )?;
    let mut sntrup_only_connector = SshConnector::new(
        only_cfg,
        MockSshServer::new(
            "SSH-2.0-OpenSSH_9.6",
            &[SSH_PQ_KEX_LATTICE_ONLY],
            Some(sntrup_only_host_key.clone()),
        ),
        MockAuthProvider::new(),
        MockCaVerifier {
            expected_sig: Vec::new(),
        },
        MockUserCaVerifier,
        MockHostSigVerifier::for_key(sntrup_only_host_key),
        FixedClock(1_700_000_100),
    );
    let only_probe = sntrup_only_connector.probe_kexinit()?;
    assert_eq!(
        only_probe.preferred_offered_kex_for_profile(CryptoProfile::HybridDefenseInDepth),
        None
    );
    let only_profile = build_profile(&tenant, "sntrup-only.example:22", sntrup_only_pin)?;
    assert!(matches!(
        appraise_ssh(
            &tenant,
            &only_profile,
            CryptoProfile::HybridDefenseInDepth,
            &only_probe.to_appraisal_input(CryptoProfile::HybridDefenseInDepth),
            1_700_000_100,
        ),
        Err(ExecutionError::CryptoProfileUnavailable {
            limit_id: Some(LIMIT_SSH_PQ),
            ..
        })
    ));
    assert_eq!(sntrup_only_connector.transport_ref().connect_calls, 0);

    // Even if a caller supplies sntrup761x25519-sha512 directly to execution appraisal, it is
    // tagged as lattice-only PQ and the connector STILL never offers it on the wire, failing
    // closed without authenticating.
    let direct_appraisal = appraise_ssh(
        &tenant,
        &profile,
        CryptoProfile::HybridDefenseInDepth,
        &TransportAppraisalInput {
            tls_version: None,
            tls_named_group: None,
            ssh_kex_algorithm: Some(SSH_PQ_KEX_LATTICE_ONLY.to_owned()),
            presented_host_identity: Some(host_pin),
        },
        1_700_000_100,
    )?;
    assert!(direct_appraisal.lattice_only_pq());

    let cred = make_cred(&tenant, client_pk_pin)?;
    let acquire_res = connector.acquire(&direct_appraisal, &cred);
    assert!(matches!(
        acquire_res,
        Err(ExecutionError::CryptoProfileUnavailable {
            limit_id: Some(LIMIT_SSH_PQ),
            ..
        })
    ));
    assert_eq!(
        connector.transport_ref().client_kex_offers_captured[0],
        vec![
            SSH_PQ_KEX_PREFERRED.to_owned(),
            SSH_STRICT_KEX_CLIENT_EXT.to_owned(),
        ]
    );
    assert_eq!(connector.auth_provider_ref().calls, 0);
    assert_eq!(connector.transport_ref().close_calls, 1);
    Ok(())
}

#[test]
fn host_ca_and_user_certificate_authentication_and_windows_openssh_floor()
-> Result<(), Box<dyn std::error::Error>> {
    let tenant = TenantId::parse("11111111-2222-4333-8444-555555555555")?;
    let ca_key_blob = encode_ed25519_public_key_blob(&[0xCA; 32])?;
    let ca_pin = try_sha512(&ca_key_blob)?;
    let valid_sig = encode_ssh_signature_blob("ssh-ed25519", b"valid-ca-signature")?;

    let host_cert_nonce = deterministic_test_nonce(32);
    let host_cert_blob = OpenSshCertificate::encode_ed25519_cert_v01(
        &host_cert_nonce,
        &[0x41; 32],
        42,
        OPENSSH_CERT_TYPE_HOST,
        "win01.example-host-cert",
        &["win01.example"],
        1_700_000_000,
        1_700_086_400,
        &[],
        &[],
        &ca_key_blob,
        &valid_sig,
    )?;

    let user_ca_key_blob = encode_ed25519_public_key_blob(&[0xCB; 32])?;
    let user_ca_pin = try_sha512(&user_ca_key_blob)?;
    let user_cert_blob = sign_mock_user_cert(&OpenSshCertificate::encode_ed25519_cert_v01(
        &deterministic_test_nonce(32),
        &[0x52; 32],
        77,
        OPENSSH_CERT_TYPE_USER,
        "munio_win_svc-user-cert",
        &["munio_win_svc"],
        1_700_000_000,
        1_700_003_600,
        &[],
        &[],
        &user_ca_key_blob,
        &encode_ssh_signature_blob("ssh-ed25519", b"placeholder-user-ca-signature")?,
    )?)?;
    let user_cert_sha512 = try_sha512(&user_cert_blob)?;

    let bin_digest = digest(0x44);
    let endpoint = SshEndpoint::parse("win01.example:22")?;
    let adapter = FixedSignedAdapter::new(
        AdapterPlatform::WindowsOpenSsh,
        r"C:\ProgramFiles\Munio\munio-ssh-adapter.exe",
        bin_digest,
    )?;
    assert!(!adapter.platform().is_jea_equivalent());

    let ca_policy = SshHostCaPolicy {
        ca_key_sha512: ca_pin,
        expected_principal: String::from("win01.example"),
        principal_binding: SshHostPrincipalBinding::MatchEndpoint,
        max_cert_validity_secs: 86_400,
        clock_uncertainty_secs: 30,
        revocations: SshHostCaRevocations::default(),
    };
    let user_cert = SshAuthMechanism::UserCertificate(SshUserCertificateAuth {
        username: String::from("munio_win_svc"),
        cert_algorithm: String::from("ssh-ed25519-cert-v01@openssh.com"),
        cert_blob: user_cert_blob,
        ca_public_key_sha512: user_ca_pin,
    });
    let cfg = SshConnectorConfig::new(
        endpoint,
        SshHostIdentityPolicy::PinnedHostCa(ca_policy),
        user_cert,
        adapter,
        ChannelLimits::default(),
    )?;

    let profile = build_profile(&tenant, "win01.example:22", ca_pin)?;
    let appraisal = appraise_ssh(
        &tenant,
        &profile,
        CryptoProfile::HybridDefenseInDepth,
        &TransportAppraisalInput {
            tls_version: None,
            tls_named_group: None,
            ssh_kex_algorithm: Some(SSH_PQ_KEX_PREFERRED.to_owned()),
            presented_host_identity: Some(ca_pin),
        },
        1_700_000_500,
    )?;
    let cred = make_cred(&tenant, user_cert_sha512)?;

    // 1. Windows OpenSSH 7.8 (below 7.9 floor) is refused before auth.
    let mut old_win_server = MockSshServer::new(
        "SSH-2.0-OpenSSH_for_Windows_7.8",
        &[SSH_PQ_KEX_PREFERRED],
        Some(host_cert_blob.clone()),
    );
    old_win_server.server_kexinit.server_host_key_algorithms =
        vec!["ssh-ed25519-cert-v01@openssh.com".to_owned()];
    let mut old_win_conn = SshConnector::new(
        cfg.clone(),
        old_win_server,
        MockAuthProvider::new(),
        MockCaVerifier {
            expected_sig: valid_sig.clone(),
        },
        MockUserCaVerifier,
        MockHostSigVerifier::for_key(host_cert_blob.clone()),
        FixedClock(1_700_000_500),
    );
    assert!(matches!(
        old_win_conn.acquire(&appraisal, &cred),
        Err(ExecutionError::Validation(_))
    ));
    assert_eq!(old_win_conn.auth_provider_ref().calls, 0);

    // 2. Windows OpenSSH 9.5 with valid Host CA cert & user cert succeeds and reports non-JEA.
    let mut good_win_server = MockSshServer::new(
        "SSH-2.0-OpenSSH_for_Windows_9.5",
        &[SSH_PQ_KEX_PREFERRED],
        Some(host_cert_blob.clone()),
    );
    good_win_server.server_kexinit.server_host_key_algorithms =
        vec!["ssh-ed25519-cert-v01@openssh.com".to_owned()];
    good_win_server.push_json_stdout(adapter_json(bin_digest, "invoke-step", "applied", &[]));
    let mut good_win_conn = SshConnector::new(
        cfg,
        good_win_server,
        MockAuthProvider::new(),
        MockCaVerifier {
            expected_sig: valid_sig,
        },
        MockUserCaVerifier,
        MockHostSigVerifier::for_key(host_cert_blob),
        FixedClock(1_700_000_500),
    );
    let mut session = good_win_conn.acquire(&appraisal, &cred)?;
    assert!(!session.is_jea_equivalent());
    assert_eq!(session.handshake().verified_host_identity(), ca_pin);
    assert!(matches!(
        good_win_conn.execute_step(&mut session, &make_input())?,
        ConnectorStepResult::Applied { .. }
    ));
    assert_eq!(
        good_win_conn.transport_ref().captured_exec_commands[0],
        r"C:\ProgramFiles\Munio\munio-ssh-adapter.exe invoke-step"
    );
    good_win_conn.release(session);
    Ok(())
}

#[test]
fn tampered_adapter_digest_and_mid_flight_connection_loss_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let tenant = TenantId::parse("11111111-2222-4333-8444-555555555555")?;
    let host_key_blob = encode_ed25519_public_key_blob(&[0x66; 32])?;
    let host_pin = try_sha512(&host_key_blob)?;
    let enrolled_bin = digest(0x44);
    let tampered_bin = digest(0xFE);

    let endpoint = SshEndpoint::parse("linux02.example:22")?;
    let adapter = FixedSignedAdapter::new(
        AdapterPlatform::Unix,
        "/usr/libexec/munio/munio-ssh-adapter",
        enrolled_bin,
    )?;
    let (auth_mech, client_pk_pin) = make_client_pk_auth("munio_svc", 0x55)?;
    let cfg = SshConnectorConfig::new(
        endpoint,
        SshHostIdentityPolicy::PinnedHostKey {
            wire_key_type: String::from("ssh-ed25519"),
            expected_sha512: host_pin,
        },
        auth_mech,
        adapter,
        ChannelLimits::default(),
    )?;

    let mut server = MockSshServer::new(
        "SSH-2.0-OpenSSH_10.0",
        &[SSH_PQ_KEX_PREFERRED],
        Some(host_key_blob.clone()),
    );
    server.push_json_stdout(adapter_json(tampered_bin, "invoke-step", "applied", &[]));
    server
        .scripted_outputs
        .push_back(Err(SshError::ConnectionLost("peer reset mid-step")));

    let mut connector = SshConnector::new(
        cfg,
        server,
        MockAuthProvider::new(),
        MockCaVerifier {
            expected_sig: Vec::new(),
        },
        MockUserCaVerifier,
        MockHostSigVerifier::for_key(host_key_blob),
        FixedClock(1_700_000_100),
    );
    let profile = build_profile(&tenant, "linux02.example:22", host_pin)?;
    let appraisal = appraise_ssh(
        &tenant,
        &profile,
        CryptoProfile::HybridDefenseInDepth,
        &TransportAppraisalInput {
            tls_version: None,
            tls_named_group: None,
            ssh_kex_algorithm: Some(SSH_PQ_KEX_PREFERRED.to_owned()),
            presented_host_identity: Some(host_pin),
        },
        1_700_000_100,
    )?;
    let cred = make_cred(&tenant, client_pk_pin)?;
    let mut session = connector.acquire(&appraisal, &cred)?;

    let input = make_input();
    // Scope mismatch against the session's bound credential fails closed before hitting the
    // transport and does not poison the healthy session.
    let mut wrong_step_input = make_input();
    wrong_step_input.step_id = String::from("action-other-step");
    assert!(matches!(
        connector.execute_step(&mut session, &wrong_step_input),
        Err(ExecutionError::IntegrityMismatch(_))
    ));
    assert!(!session.is_poisoned());
    assert!(connector.transport_ref().captured_exec_commands.is_empty());

    assert!(matches!(
        connector.execute_step(&mut session, &input),
        Err(ExecutionError::IntegrityMismatch(_))
    ));
    assert!(session.is_poisoned());
    assert!(matches!(
        session.poison_reason(),
        Some(SshError::Integrity(_))
    ));
    // Reusing a session poisoned by an integrity failure preserves IntegrityMismatch (never
    // masking it as ConnectionLost) and never touches the transport again.
    assert!(matches!(
        connector.verify_postcondition(&mut session, &input),
        Err(ExecutionError::IntegrityMismatch(_))
    ));
    assert_eq!(connector.transport_ref().captured_exec_commands.len(), 1);
    connector.release(session);

    let mut session2 = connector.acquire(&appraisal, &cred)?;
    assert_eq!(
        connector.execute_step(&mut session2, &input)?,
        ConnectorStepResult::ConnectionLost
    );
    assert!(session2.is_poisoned());
    assert!(matches!(
        session2.poison_reason(),
        Some(SshError::ConnectionLost(_))
    ));
    assert_eq!(
        connector.verify_postcondition(&mut session2, &input)?,
        PostconditionResult::ConnectionLost
    );
    assert_eq!(connector.transport_ref().captured_exec_commands.len(), 2);
    connector.release(session2);
    Ok(())
}

#[test]
fn strict_kex_and_exchange_hash_signature_enforced_before_authentication()
-> Result<(), Box<dyn std::error::Error>> {
    let tenant = TenantId::parse("11111111-2222-4333-8444-555555555555")?;
    let host_key_blob = encode_ed25519_public_key_blob(&[0x77; 32])?;
    let host_pin = try_sha512(&host_key_blob)?;

    let endpoint = SshEndpoint::parse("linux03.example:22")?;
    let adapter = FixedSignedAdapter::new(
        AdapterPlatform::Unix,
        "/usr/libexec/munio/munio-ssh-adapter",
        digest(0x44),
    )?;
    let (auth_mech, client_pk_pin) = make_client_pk_auth("munio_svc", 0x55)?;
    let cfg = SshConnectorConfig::new(
        endpoint,
        SshHostIdentityPolicy::PinnedHostKey {
            wire_key_type: String::from("ssh-ed25519"),
            expected_sha512: host_pin,
        },
        auth_mech,
        adapter,
        ChannelLimits::default(),
    )?;
    let profile = build_profile(&tenant, "linux03.example:22", host_pin)?;
    let appraisal = appraise_ssh(
        &tenant,
        &profile,
        CryptoProfile::HybridDefenseInDepth,
        &TransportAppraisalInput {
            tls_version: None,
            tls_named_group: None,
            ssh_kex_algorithm: Some(SSH_PQ_KEX_PREFERRED.to_owned()),
            presented_host_identity: Some(host_pin),
        },
        1_700_000_100,
    )?;
    let cred = make_cred(&tenant, client_pk_pin)?;

    // 1. Missing server strict-KEX marker is refused before auth.
    let mut no_strict_marker = MockSshServer::new(
        "SSH-2.0-OpenSSH_10.0",
        &[SSH_PQ_KEX_PREFERRED],
        Some(host_key_blob.clone()),
    );
    no_strict_marker
        .server_kexinit
        .kex_algorithms
        .retain(|alg| alg != SSH_STRICT_KEX_SERVER_EXT);
    let mut conn = SshConnector::new(
        cfg.clone(),
        no_strict_marker,
        MockAuthProvider::new(),
        MockCaVerifier {
            expected_sig: Vec::new(),
        },
        MockUserCaVerifier,
        MockHostSigVerifier::for_key(host_key_blob.clone()),
        FixedClock(1_700_000_100),
    );
    assert!(matches!(
        conn.acquire(&appraisal, &cred),
        Err(ExecutionError::Connector(_))
    ));
    assert_eq!(conn.auth_provider_ref().calls, 0);
    assert_eq!(conn.transport_ref().close_calls, 1);

    // 2. Server strict-KEX advertised but transport did not enforce framing rules.
    let mut not_enforced = MockSshServer::new(
        "SSH-2.0-OpenSSH_10.0",
        &[SSH_PQ_KEX_PREFERRED],
        Some(host_key_blob.clone()),
    );
    not_enforced.strict_kex_enforced = false;
    let mut conn = SshConnector::new(
        cfg.clone(),
        not_enforced,
        MockAuthProvider::new(),
        MockCaVerifier {
            expected_sig: Vec::new(),
        },
        MockUserCaVerifier,
        MockHostSigVerifier::for_key(host_key_blob.clone()),
        FixedClock(1_700_000_100),
    );
    assert!(matches!(
        conn.acquire(&appraisal, &cred),
        Err(ExecutionError::Connector(_))
    ));
    assert_eq!(conn.auth_provider_ref().calls, 0);
    assert_eq!(conn.transport_ref().close_calls, 1);

    // 3. Missing exchange-hash host signature is refused before auth.
    let mut missing_sig = MockSshServer::new(
        "SSH-2.0-OpenSSH_10.0",
        &[SSH_PQ_KEX_PREFERRED],
        Some(host_key_blob.clone()),
    );
    missing_sig.override_exchange_hash_signature = Some(None);
    let mut conn = SshConnector::new(
        cfg.clone(),
        missing_sig,
        MockAuthProvider::new(),
        MockCaVerifier {
            expected_sig: Vec::new(),
        },
        MockUserCaVerifier,
        MockHostSigVerifier::for_key(host_key_blob.clone()),
        FixedClock(1_700_000_100),
    );
    assert!(matches!(
        conn.acquire(&appraisal, &cred),
        Err(ExecutionError::Connector(_))
    ));
    assert_eq!(conn.auth_provider_ref().calls, 0);
    assert_eq!(conn.transport_ref().close_calls, 1);

    // 4. Forged exchange-hash signature bytes fail cryptographic verifier before auth.
    let mut forged_sig = MockSshServer::new(
        "SSH-2.0-OpenSSH_10.0",
        &[SSH_PQ_KEX_PREFERRED],
        Some(host_key_blob.clone()),
    );
    let forged_h = forged_sig.exchange_hash.clone();
    forged_sig.override_exchange_hash_signature = Some(Some(UnverifiedExchangeHashSignature {
        signature_algorithm: String::from("ssh-ed25519"),
        exchange_hash: forged_h,
        signature_bytes: encode_ssh_signature_blob("ssh-ed25519", b"forged-exchange-hash-sig")?,
    }));
    let mut conn = SshConnector::new(
        cfg,
        forged_sig,
        MockAuthProvider::new(),
        MockCaVerifier {
            expected_sig: Vec::new(),
        },
        MockUserCaVerifier,
        MockHostSigVerifier::for_key(host_key_blob),
        FixedClock(1_700_000_100),
    );
    assert!(matches!(
        conn.acquire(&appraisal, &cred),
        Err(ExecutionError::HostKeyMismatch)
    ));
    assert_eq!(conn.auth_provider_ref().calls, 0);
    assert_eq!(conn.transport_ref().close_calls, 1);
    Ok(())
}

#[test]
fn adapter_evidence_digest_is_domain_separated_over_contextualized_envelope()
-> Result<(), Box<dyn std::error::Error>> {
    let tenant = TenantId::parse("11111111-2222-4333-8444-555555555555")?;
    let host_key_blob = encode_ed25519_public_key_blob(&[0x99; 32])?;
    let host_pin = try_sha512(&host_key_blob)?;
    let bin_digest = digest(0x44);

    let endpoint = SshEndpoint::parse("linux04.example:22")?;
    let adapter = FixedSignedAdapter::new(
        AdapterPlatform::Unix,
        "/usr/libexec/munio/munio-ssh-adapter",
        bin_digest,
    )?;
    let (auth_mech, client_pk_pin) = make_client_pk_auth("munio_svc", 0x55)?;
    let cfg = SshConnectorConfig::new(
        endpoint,
        SshHostIdentityPolicy::PinnedHostKey {
            wire_key_type: String::from("ssh-ed25519"),
            expected_sha512: host_pin,
        },
        auth_mech,
        adapter,
        ChannelLimits::default(),
    )?;

    let input = make_input();
    let request_bytes = TypedSshOperation::InvokeStep.encode_structured_stdin(&input)?;
    let request_sha512 = try_sha512(&request_bytes)?;
    let canonical_payload = adapter_json(bin_digest, "invoke-step", "applied", &[]);
    let mut server = MockSshServer::new(
        "SSH-2.0-OpenSSH_10.0",
        &[SSH_PQ_KEX_PREFERRED],
        Some(host_key_blob.clone()),
    );
    let session_id_sha512 = server.session_id_sha512;
    server.push_json_stdout(canonical_payload.clone());

    let parsed_resp = mcj1::parse(&canonical_payload)?;
    let mut env_map = BTreeMap::new();
    env_map.insert(
        String::from("host_identity_kind"),
        JsonValue::String(String::from("pinned_host_key")),
    );
    env_map.insert(
        String::from("host_identity_sha512"),
        JsonValue::String(host_pin.to_hex()),
    );
    env_map.insert(
        String::from("request_sha512"),
        JsonValue::String(request_sha512.to_hex()),
    );
    env_map.insert(String::from("response"), parsed_resp);
    env_map.insert(
        String::from("session_id_sha512"),
        JsonValue::String(session_id_sha512.to_hex()),
    );
    let env_canonical = JsonValue::Object(env_map).to_canonical_string()?;
    let expected_domain_digest = try_sha512_domain(
        DOMAIN_SSH_ADAPTER_EVIDENCE_SHA512_TAG,
        env_canonical.as_bytes(),
    )?;
    let raw_payload_digest = try_sha512_domain(
        DOMAIN_SSH_ADAPTER_EVIDENCE_SHA512_TAG,
        canonical_payload.as_bytes(),
    )?;
    assert_ne!(expected_domain_digest, raw_payload_digest);

    let mut connector = SshConnector::new(
        cfg,
        server,
        MockAuthProvider::new(),
        MockCaVerifier {
            expected_sig: Vec::new(),
        },
        MockUserCaVerifier,
        MockHostSigVerifier::for_key(host_key_blob),
        FixedClock(1_700_000_100),
    );
    let profile = build_profile(&tenant, "linux04.example:22", host_pin)?;
    let appraisal = appraise_ssh(
        &tenant,
        &profile,
        CryptoProfile::HybridDefenseInDepth,
        &TransportAppraisalInput {
            tls_version: None,
            tls_named_group: None,
            ssh_kex_algorithm: Some(SSH_PQ_KEX_PREFERRED.to_owned()),
            presented_host_identity: Some(host_pin),
        },
        1_700_000_100,
    )?;
    let cred = make_cred(&tenant, client_pk_pin)?;
    let mut session = connector.acquire(&appraisal, &cred)?;

    let step = connector.execute_step(&mut session, &input)?;
    assert_eq!(
        step,
        ConnectorStepResult::Applied {
            evidence_digest: expected_domain_digest
        }
    );
    connector.release(session);
    Ok(())
}

#[test]
fn host_ca_principal_binding_and_exec_deadline_poisoning_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let tenant = TenantId::parse("11111111-2222-4333-8444-555555555555")?;
    let ca_key_blob = encode_ed25519_public_key_blob(&[0xCA; 32])?;
    let ca_pin = try_sha512(&ca_key_blob)?;
    let valid_sig = encode_ssh_signature_blob("ssh-ed25519", b"valid-ca-signature")?;
    let host_cert_blob = OpenSshCertificate::encode_ed25519_cert_v01(
        &deterministic_test_nonce(32),
        &[0x45; 32],
        55,
        OPENSSH_CERT_TYPE_HOST,
        "alias-host-cert",
        &["node01.internal.example"],
        1_700_000_000,
        1_700_086_400,
        &[],
        &[],
        &ca_key_blob,
        &valid_sig,
    )?;
    let bin_digest = digest(0x44);
    let adapter = FixedSignedAdapter::new(
        AdapterPlatform::Unix,
        "/usr/libexec/munio/munio-ssh-adapter",
        bin_digest,
    )?;
    let (auth_mech, client_pk_pin) = make_client_pk_auth("munio_svc", 0x55)?;

    // 1. Default MatchEndpoint refuses mismatched endpoint host vs Host CA expected_principal.
    let endpoint = SshEndpoint::parse("198.51.100.10:22")?;
    let mismatch_ca = SshHostCaPolicy {
        ca_key_sha512: ca_pin,
        expected_principal: String::from("node01.internal.example"),
        principal_binding: SshHostPrincipalBinding::MatchEndpoint,
        max_cert_validity_secs: 86_400,
        clock_uncertainty_secs: 30,
        revocations: SshHostCaRevocations::default(),
    };
    assert!(matches!(
        SshConnectorConfig::new(
            endpoint.clone(),
            SshHostIdentityPolicy::PinnedHostCa(mismatch_ca),
            auth_mech.clone(),
            adapter.clone(),
            ChannelLimits::default(),
        ),
        Err(SshError::Validation(_))
    ));

    // 2. ExplicitAlias authorizes dialing `198.51.100.10:22` while verifying principal
    // `node01.internal.example`, and exec deadline expiry poisons the session against reuse.
    let alias_ca = SshHostCaPolicy {
        ca_key_sha512: ca_pin,
        expected_principal: String::from("node01.internal.example"),
        principal_binding: SshHostPrincipalBinding::ExplicitAlias {
            authorized_endpoint_host: String::from("198.51.100.10"),
        },
        max_cert_validity_secs: 86_400,
        clock_uncertainty_secs: 30,
        revocations: SshHostCaRevocations::default(),
    };
    let cfg = SshConnectorConfig::new(
        endpoint,
        SshHostIdentityPolicy::PinnedHostCa(alias_ca),
        auth_mech,
        adapter,
        ChannelLimits::default(),
    )?
    .with_operation_timeouts(SshOperationTimeouts {
        probe_secs: 5,
        connect_secs: 10,
        auth_secs: 10,
        exec_secs: 15,
    })?;

    let mut server = MockSshServer::new(
        "SSH-2.0-OpenSSH_10.0",
        &[SSH_PQ_KEX_PREFERRED],
        Some(host_cert_blob.clone()),
    );
    server.server_kexinit.server_host_key_algorithms =
        vec!["ssh-ed25519-cert-v01@openssh.com".to_owned()];
    server.push_json_stdout(adapter_json(bin_digest, "invoke-step", "applied", &[]));
    server.push_json_stdout(adapter_json(
        bin_digest,
        "verify-postcondition",
        "verified",
        &[],
    ));

    let mut connector = SshConnector::new(
        cfg,
        server,
        MockAuthProvider::new(),
        MockCaVerifier {
            expected_sig: valid_sig,
        },
        MockUserCaVerifier,
        MockHostSigVerifier::for_key(host_cert_blob),
        SequenceClock::new(&[
            1_700_000_100, // acquire before connect
            1_700_000_101, // acquire after connect
            1_700_000_102, // acquire before auth
            1_700_000_103, // acquire after auth
            1_700_000_110, // exec before (deadline = 125)
            1_700_000_125, // exec after -> expired!
        ]),
    );

    let profile = build_profile(&tenant, "198.51.100.10:22", ca_pin)?;
    let appraisal = appraise_ssh(
        &tenant,
        &profile,
        CryptoProfile::HybridDefenseInDepth,
        &TransportAppraisalInput {
            tls_version: None,
            tls_named_group: None,
            ssh_kex_algorithm: Some(SSH_PQ_KEX_PREFERRED.to_owned()),
            presented_host_identity: Some(ca_pin),
        },
        1_700_000_100,
    )?;
    let cred = make_cred(&tenant, client_pk_pin)?;
    let mut session = connector.acquire(&appraisal, &cred)?;

    let input = make_input();
    assert_eq!(
        connector.execute_step(&mut session, &input)?,
        ConnectorStepResult::ConnectionLost
    );
    assert!(session.is_poisoned());
    // Subsequent call on poisoned session never hits the transport again.
    assert_eq!(
        connector.verify_postcondition(&mut session, &input)?,
        PostconditionResult::ConnectionLost
    );
    assert_eq!(connector.transport_ref().captured_exec_commands.len(), 1);
    connector.release(session);
    Ok(())
}

#[test]
fn tampered_user_certificate_signature_fails_closed_before_auth_provider()
-> Result<(), Box<dyn std::error::Error>> {
    let tenant = TenantId::parse("11111111-2222-4333-8444-555555555555")?;
    let host_key_blob = encode_ed25519_public_key_blob(&[0x71; 32])?;
    let host_pin = try_sha512(&host_key_blob)?;
    let user_ca_key_blob = encode_ed25519_public_key_blob(&[0xCD; 32])?;
    let user_ca_pin = try_sha512(&user_ca_key_blob)?;

    let valid_user_cert = sign_mock_user_cert(&OpenSshCertificate::encode_ed25519_cert_v01(
        &deterministic_test_nonce(32),
        &[0x53; 32],
        91,
        OPENSSH_CERT_TYPE_USER,
        "munio-user-cert",
        &["munio_svc"],
        1_700_000_000,
        1_700_003_600,
        &[],
        &[],
        &user_ca_key_blob,
        &encode_ssh_signature_blob("ssh-ed25519", b"placeholder")?,
    )?)?;
    let parsed = OpenSshCertificate::parse(&valid_user_cert)?;

    // Case 1: forged signature bytes over intact signed_bytes.
    let mut forged_sig_w = SshWireWriter::new();
    forged_sig_w.write_raw(&parsed.signed_bytes);
    forged_sig_w.write_bytes(&encode_ssh_signature_blob(
        "ssh-ed25519",
        b"forged-user-ca",
    )?)?;
    let forged_sig_cert = forged_sig_w.into_bytes();

    // Case 2: mutated certificate body (serial bumped) keeping original signature.
    let tampered_body_cert = OpenSshCertificate::encode_ed25519_cert_v01(
        &parsed.nonce,
        &[0x53; 32],
        92,
        OPENSSH_CERT_TYPE_USER,
        "munio-user-cert",
        &["munio_svc"],
        1_700_000_000,
        1_700_003_600,
        &[],
        &[],
        &user_ca_key_blob,
        &parsed.signature,
    )?;

    let profile = build_profile(&tenant, "linux05.example:22", host_pin)?;
    let appraisal = appraise_ssh(
        &tenant,
        &profile,
        CryptoProfile::HybridDefenseInDepth,
        &TransportAppraisalInput {
            tls_version: None,
            tls_named_group: None,
            ssh_kex_algorithm: Some(SSH_PQ_KEX_PREFERRED.to_owned()),
            presented_host_identity: Some(host_pin),
        },
        1_700_000_100,
    )?;

    for bad_cert in [forged_sig_cert, tampered_body_cert] {
        let cert_sha512 = try_sha512(&bad_cert)?;
        let cfg = SshConnectorConfig::new(
            SshEndpoint::parse("linux05.example:22")?,
            SshHostIdentityPolicy::PinnedHostKey {
                wire_key_type: String::from("ssh-ed25519"),
                expected_sha512: host_pin,
            },
            SshAuthMechanism::UserCertificate(SshUserCertificateAuth {
                username: String::from("munio_svc"),
                cert_algorithm: String::from("ssh-ed25519-cert-v01@openssh.com"),
                cert_blob: bad_cert,
                ca_public_key_sha512: user_ca_pin,
            }),
            FixedSignedAdapter::new(
                AdapterPlatform::Unix,
                "/usr/libexec/munio/munio-ssh-adapter",
                digest(0x44),
            )?,
            ChannelLimits::default(),
        )?;
        let server = MockSshServer::new(
            "SSH-2.0-OpenSSH_10.0",
            &[SSH_PQ_KEX_PREFERRED],
            Some(host_key_blob.clone()),
        );
        let mut connector = SshConnector::new(
            cfg,
            server,
            MockAuthProvider::new(),
            MockCaVerifier {
                expected_sig: Vec::new(),
            },
            MockUserCaVerifier,
            MockHostSigVerifier::for_key(host_key_blob.clone()),
            FixedClock(1_700_000_100),
        );
        let cred = make_cred(&tenant, cert_sha512)?;
        assert!(matches!(
            connector.acquire(&appraisal, &cred),
            Err(ExecutionError::AuthDenied(_))
        ));
        assert_eq!(connector.auth_provider_ref().calls, 0);
        assert_eq!(connector.transport_ref().auth_calls, 0);
        assert_eq!(connector.transport_ref().close_calls, 1);
    }
    Ok(())
}

#[test]
fn openssh_sk_host_key_signature_framing_verified_end_to_end()
-> Result<(), Box<dyn std::error::Error>> {
    let tenant = TenantId::parse("11111111-2222-4333-8444-555555555555")?;
    let mut sk_key_w = SshWireWriter::new();
    sk_key_w.write_bytes(b"sk-ssh-ed25519@openssh.com")?;
    sk_key_w.write_bytes(&[0x3A; 32])?;
    sk_key_w.write_bytes(b"ssh:")?;
    let sk_host_key_blob = sk_key_w.into_bytes();
    let sk_host_pin = try_sha512(&sk_host_key_blob)?;

    let expected_meta = SshSkSignatureMetadata {
        flags: 0x01,
        counter: 7,
    };
    let sk_sig_bytes = encode_ssh_sk_signature_blob(
        "sk-ssh-ed25519@openssh.com",
        b"valid-sk-exchange-hash-sig",
        expected_meta,
    )?;

    let (auth_mech, client_pk_pin) = make_client_pk_auth("munio_svc", 0x55)?;
    let cfg = SshConnectorConfig::new(
        SshEndpoint::parse("fido01.example:22")?,
        SshHostIdentityPolicy::PinnedHostKey {
            wire_key_type: String::from("sk-ssh-ed25519@openssh.com"),
            expected_sha512: sk_host_pin,
        },
        auth_mech,
        FixedSignedAdapter::new(
            AdapterPlatform::Unix,
            "/usr/libexec/munio/munio-ssh-adapter",
            digest(0x44),
        )?,
        ChannelLimits::default(),
    )?;

    let mut server = MockSshServer::new(
        "SSH-2.0-OpenSSH_10.0",
        &[SSH_PQ_KEX_PREFERRED],
        Some(sk_host_key_blob.clone()),
    );
    server.server_kexinit.server_host_key_algorithms =
        vec!["sk-ssh-ed25519@openssh.com".to_owned()];
    let expected_raw_h = server.exchange_hash.clone();
    server.override_exchange_hash_signature = Some(Some(UnverifiedExchangeHashSignature {
        signature_algorithm: String::from("sk-ssh-ed25519@openssh.com"),
        exchange_hash: expected_raw_h.clone(),
        signature_bytes: sk_sig_bytes.clone(),
    }));

    let mut connector = SshConnector::new(
        cfg,
        server,
        MockAuthProvider::new(),
        MockCaVerifier {
            expected_sig: Vec::new(),
        },
        MockUserCaVerifier,
        MockHostSigVerifier::with_expected(
            sk_host_key_blob,
            "sk-ssh-ed25519@openssh.com",
            sk_sig_bytes,
        ),
        FixedClock(1_700_000_100),
    );
    let profile = build_profile(&tenant, "fido01.example:22", sk_host_pin)?;
    let appraisal = appraise_ssh(
        &tenant,
        &profile,
        CryptoProfile::HybridDefenseInDepth,
        &TransportAppraisalInput {
            tls_version: None,
            tls_named_group: None,
            ssh_kex_algorithm: Some(SSH_PQ_KEX_PREFERRED.to_owned()),
            presented_host_identity: Some(sk_host_pin),
        },
        1_700_000_100,
    )?;
    let cred = make_cred(&tenant, client_pk_pin)?;
    let session = connector.acquire(&appraisal, &cred)?;
    assert_eq!(
        session.handshake().exchange_hash_signature().sk_metadata(),
        Some(expected_meta)
    );
    assert_eq!(
        session.handshake().session_id().as_bytes(),
        expected_raw_h.as_slice()
    );
    assert_eq!(connector.transport_ref().captured_auth_tokens.len(), 1);
    connector.release(session);
    Ok(())
}

#[test]
fn probe_kex_selection_ignores_unsupported_first_server_entry_and_respects_profile()
-> Result<(), Box<dyn std::error::Error>> {
    let host_key_blob = encode_ed25519_public_key_blob(&[0x33; 32])?;
    let host_pin = try_sha512(&host_key_blob)?;
    let (auth_mech, _) = make_client_pk_auth("munio_svc", 0x55)?;
    let cfg = SshConnectorConfig::new(
        SshEndpoint::parse("mixed-kex.example:22")?,
        SshHostIdentityPolicy::PinnedHostKey {
            wire_key_type: String::from("ssh-ed25519"),
            expected_sha512: host_pin,
        },
        auth_mech,
        FixedSignedAdapter::new(
            AdapterPlatform::Unix,
            "/usr/libexec/munio/munio-ssh-adapter",
            digest(0x44),
        )?,
        ChannelLimits::default(),
    )?;

    // Server leads with an unsupported legacy DH group and reverses P-384 ahead of Curve25519.
    let server = MockSshServer::new(
        "SSH-2.0-OpenSSH_8.9",
        &[
            "diffie-hellman-group14-sha256",
            "ecdh-sha2-nistp384",
            "curve25519-sha256",
        ],
        Some(host_key_blob.clone()),
    );
    let mut connector = SshConnector::new(
        cfg,
        server,
        MockAuthProvider::new(),
        MockCaVerifier {
            expected_sig: Vec::new(),
        },
        MockUserCaVerifier,
        MockHostSigVerifier::for_key(host_key_blob),
        FixedClock(1_700_000_100),
    );

    let probe = connector.probe_kexinit()?;
    let hybrid_input = probe.to_appraisal_input(CryptoProfile::HybridDefenseInDepth);
    assert_eq!(
        hybrid_input.ssh_kex_algorithm.as_deref(),
        Some("curve25519-sha256")
    );
    assert!(munio_execution::is_admitted_ssh_exception_kex(
        CryptoProfile::HybridDefenseInDepth,
        hybrid_input.ssh_kex_algorithm.as_deref(),
    ));

    let cnsa_input = probe.to_appraisal_input(CryptoProfile::Cnsa2_0);
    assert_eq!(
        cnsa_input.ssh_kex_algorithm.as_deref(),
        Some("ecdh-sha2-nistp384")
    );
    assert!(munio_execution::is_admitted_ssh_exception_kex(
        CryptoProfile::Cnsa2_0,
        cnsa_input.ssh_kex_algorithm.as_deref(),
    ));
    assert_eq!(connector.auth_provider_ref().calls, 0);
    assert_eq!(connector.transport_ref().connect_calls, 0);
    Ok(())
}
